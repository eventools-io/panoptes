// Per-request admission for active red-team traffic.
//
// Every request that an active check or a bundled tool wants to send passes through `admit`
// first. Nothing is cached between requests: the workflow, its scope rules and the selected
// principal are read again each time, so revoking consent, narrowing scope or changing a
// credential stops the very next request. So does the requester of the run losing the authority
// to run active tests. A refusal is a fixed sentence without target data.

import type { LookupAddress } from 'node:dns';
import {
  REDTEAM_HTTP_METHODS,
  namesMethodOverride,
  redteamRecords,
  redteamScopeAllows,
  type RedteamHttpMethod,
  type RedteamRequester,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import type { z } from 'zod';
import { isPrivateAddress } from '../net.js';
import { redteamProbeInternals } from './probe.js';

const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;

type Workflow = z.output<typeof workflowRow>;
type Scope = z.output<typeof scopeRow>;
type Principal = z.output<typeof principalRow>;

const METHODS: ReadonlySet<string> = new Set(REDTEAM_HTTP_METHODS);
const MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH']);
/** How many one-second rate windows a request may wait for a slot before it is refused. */
const SLOT_ATTEMPTS = 10;

export type Admission =
  | {
      readonly allow: true;
      readonly addresses: readonly LookupAddress[];
      readonly slot: Date;
      readonly method: RedteamHttpMethod;
      /** The check classes the workflow forbids, as read for this request. */
      readonly forbiddenClasses: readonly string[];
    }
  | { readonly allow: false; readonly reason: string };

export interface AdmissionRequest {
  readonly url: URL;
  readonly method: string;
  /** True when the request carries the selected principal's authorization value. */
  readonly credentialed?: boolean;
  /** The request body, when the caller built it. It is searched for a method override. */
  readonly body?: string | undefined;
  /** The check class this request serves, when it serves one. Forbidden classes are refused. */
  readonly checkClass?: string | undefined;
}

export interface AdmissionConfig {
  readonly db: Sql;
  /** The workflow as it was when the job started; a changed target ends the run. */
  readonly workflow: Workflow;
  /** Origins this job may address. Scope rules still decide each URL inside them. */
  readonly origins: ReadonlySet<string>;
  readonly principal: Principal | null;
  /** Who asked for the run. Checked again for every request; a run without one cannot exist. */
  readonly requester: RedteamRequester;
  readonly includeMutating: boolean;
  readonly maxRequests: number;
  readonly signal: AbortSignal;
  readonly resolve: (hostname: string) => Promise<readonly LookupAddress[]>;
  readonly now: () => Date;
  readonly sleep: (ms: number) => Promise<void>;
}

export interface AdmissionGate {
  admit(request: AdmissionRequest): Promise<Admission>;
  /** Requests admitted so far. A refused request costs nothing. */
  used(): number;
  remaining(): number;
}

export const ADMISSION_REFUSALS = {
  cancelled: 'The job was cancelled.',
  budget: 'The request budget of this run is used up.',
  method: 'The method is not one a red-team workflow may send.',
  neverDelete: 'DELETE is never sent by active checks.',
  mutating: 'Write methods need the include_mutating option.',
  override: 'A request that names a method override is not sent.',
  target: 'The target is outside the origins selected for this run.',
  consent: 'The workflow consent, mode or target changed.',
  requester: 'The requester of this run may no longer run active tests.',
  forbidden: 'The engagement rules forbid this method.',
  forbiddenClass: 'The engagement rules forbid this check class.',
  scope: 'The target is outside the engagement scope.',
  dns: 'DNS or private-address policy refused the target.',
  https: 'Principal authorization requires HTTPS.',
  principal: 'The selected principal authorization changed.',
  rate: 'The shared per-host request rate limit stayed exhausted.',
  policy: 'The workflow request policy changed during admission.',
} as const;

function refuse(reason: string): Admission {
  return { allow: false, reason };
}

function sameBytes(left: Uint8Array | null, right: Uint8Array | null): boolean {
  if (left === null || right === null) return left === right;
  return Buffer.from(left).equals(Buffer.from(right));
}

function samePolicy(left: Workflow, right: Workflow): boolean {
  // Compared as sets, in both directions: a stored list may hold a method twice, and a list
  // of the same length can still forbid something new.
  return (
    left.base_url === right.base_url &&
    left.environment === right.environment &&
    left.rate_limit === right.rate_limit &&
    left.forbidden_methods.every((method) => right.forbidden_methods.includes(method)) &&
    right.forbidden_methods.every((method) => left.forbidden_methods.includes(method))
  );
}

async function currentPolicy(
  db: Sql,
  workflowId: string
): Promise<{ workflow: Workflow; scopes: Scope[] } | null> {
  const [workflows, scopes] = await Promise.all([
    db`select * from redteam_workflows where id = ${workflowId}`,
    db`select * from redteam_scope_rules where workflow_id = ${workflowId}`,
  ]);
  if (workflows[0] === undefined) return null;
  return {
    workflow: workflowRow.parse(workflows[0]),
    scopes: scopes.map((row) => scopeRow.parse(row)),
  };
}

/**
 * Whether the requester of a run is still an active administrator, and the token still valid
 * when one was used. The scanner role cannot read accounts or tokens; the database answers
 * this one question for it.
 */
export async function requesterActive(
  db: Sql | TransactionSql,
  requester: RedteamRequester
): Promise<boolean> {
  const [row] = await db<{ active: boolean | null }[]>`
    select redteam_requester_active(
      ${requester.account_id}::uuid, ${requester.token_id ?? null}::uuid) as active`;
  return row?.active === true;
}

/** Builds the gate one job uses for all of its target traffic. */
export function createAdmissionGate(config: AdmissionConfig): AdmissionGate {
  let used = 0;
  const started = config.workflow;
  const consents = (workflow: Workflow): boolean =>
    workflow.write_acknowledged &&
    workflow.execution_mode === 'offensive' &&
    workflow.base_url === started.base_url;
  const admit = async (request: AdmissionRequest): Promise<Admission> => {
    if (config.signal.aborted) return refuse(ADMISSION_REFUSALS.cancelled);
    if (used >= config.maxRequests) return refuse(ADMISSION_REFUSALS.budget);
    const method = request.method.toUpperCase();
    const url = request.url;
    if (!METHODS.has(method)) return refuse(ADMISSION_REFUSALS.method);
    if (method === 'DELETE') return refuse(ADMISSION_REFUSALS.neverDelete);
    if (MUTATING.has(method) && !config.includeMutating) return refuse(ADMISSION_REFUSALS.mutating);
    // Some frameworks let a parameter replace the request method. The target would then act on
    // a method that no rule here judged, so such a request is not sent at all.
    if (namesMethodOverride(url.search)) return refuse(ADMISSION_REFUSALS.override);
    if (request.body !== undefined && namesMethodOverride(request.body))
      return refuse(ADMISSION_REFUSALS.override);
    // Some frameworks tunnel the method through a query parameter that is simply called
    // "method". On a read that name is ordinary; on a write it could turn the request into
    // a DELETE, so a write with such a parameter is not sent.
    if (
      MUTATING.has(method) &&
      [...url.searchParams.keys()].some((name) => name.trim().toLowerCase() === 'method')
    )
      return refuse(ADMISSION_REFUSALS.override);
    if (
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      url.username !== '' ||
      url.password !== '' ||
      !config.origins.has(url.origin)
    )
      return refuse(ADMISSION_REFUSALS.target);
    const credentialed = request.credentialed === true;
    if (credentialed && url.protocol !== 'https:') return refuse(ADMISSION_REFUSALS.https);
    const [first, mayStart] = await Promise.all([
      currentPolicy(config.db, started.id),
      requesterActive(config.db, config.requester),
    ]);
    if (first === null || !consents(first.workflow)) return refuse(ADMISSION_REFUSALS.consent);
    if (!mayStart) return refuse(ADMISSION_REFUSALS.requester);
    if (first.workflow.forbidden_methods.includes(method))
      return refuse(ADMISSION_REFUSALS.forbidden);
    if (
      request.checkClass !== undefined &&
      first.workflow.forbidden_classes.includes(request.checkClass)
    )
      return refuse(ADMISSION_REFUSALS.forbiddenClass);
    if (!redteamScopeAllows(first.scopes, url.toString()).allowed)
      return refuse(ADMISSION_REFUSALS.scope);
    let addresses: readonly LookupAddress[];
    try {
      addresses = await redteamProbeInternals.validatedAddresses(
        url,
        first.scopes,
        first.workflow.environment,
        config.resolve
      );
    } catch {
      return refuse(ADMISSION_REFUSALS.dns);
    }
    let slot: Date | null = null;
    for (let attempt = 0; attempt < SLOT_ATTEMPTS && slot === null; attempt += 1) {
      if (config.signal.aborted) return refuse(ADMISSION_REFUSALS.cancelled);
      slot = await redteamProbeInternals.reserveSlot(
        config.db,
        started.id,
        url.host,
        first.workflow.rate_limit,
        config.now,
        config.sleep
      );
    }
    if (slot === null) return refuse(ADMISSION_REFUSALS.rate);
    // Read everything again after the wait for a slot. A change made while this request was
    // queued must not be outrun by it.
    const [final, maySend] = await Promise.all([
      currentPolicy(config.db, started.id),
      requesterActive(config.db, config.requester),
    ]);
    if (final === null || !consents(final.workflow)) return refuse(ADMISSION_REFUSALS.consent);
    if (!maySend) return refuse(ADMISSION_REFUSALS.requester);
    if (!samePolicy(first.workflow, final.workflow)) return refuse(ADMISSION_REFUSALS.policy);
    // The rules as they are now decide, not the rules as they were before the wait.
    if (final.workflow.forbidden_methods.includes(method))
      return refuse(ADMISSION_REFUSALS.forbidden);
    if (
      request.checkClass !== undefined &&
      final.workflow.forbidden_classes.includes(request.checkClass)
    )
      return refuse(ADMISSION_REFUSALS.forbiddenClass);
    if (!redteamScopeAllows(final.scopes, url.toString()).allowed)
      return refuse(ADMISSION_REFUSALS.scope);
    if (
      !redteamProbeInternals.explicitPrivateScope(final.scopes, url, final.workflow.environment) &&
      addresses.some((entry) => isPrivateAddress(entry.address))
    )
      return refuse(ADMISSION_REFUSALS.dns);
    if (credentialed) {
      const selected = config.principal;
      if (selected === null) return refuse(ADMISSION_REFUSALS.principal);
      const [raw] = await config.db`
        select * from redteam_principals
        where id = ${selected.id} and workflow_id = ${started.id}`;
      const fresh = raw === undefined ? undefined : principalRow.parse(raw);
      if (
        fresh === undefined ||
        fresh.authorization_fingerprint !== selected.authorization_fingerprint ||
        !sameBytes(fresh.authorization_ciphertext, selected.authorization_ciphertext) ||
        !sameBytes(fresh.authorization_iv, selected.authorization_iv) ||
        !sameBytes(fresh.authorization_auth_tag, selected.authorization_auth_tag) ||
        fresh.name !== selected.name ||
        fresh.role !== selected.role ||
        fresh.tenant !== selected.tenant
      )
        return refuse(ADMISSION_REFUSALS.principal);
    }
    if (config.signal.aborted) return refuse(ADMISSION_REFUSALS.cancelled);
    if (used >= config.maxRequests) return refuse(ADMISSION_REFUSALS.budget);
    used += 1;
    return {
      allow: true,
      addresses,
      slot,
      method: method as RedteamHttpMethod,
      forbiddenClasses: final.workflow.forbidden_classes,
    };
  };
  return {
    admit,
    used: () => used,
    remaining: () => Math.max(0, config.maxRequests - used),
  };
}
