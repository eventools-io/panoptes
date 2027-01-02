// Per-request admission for active red-team traffic.
//
// Every request that an active check or a bundled tool wants to send passes through `admit`
// first. Nothing is cached between requests: the workflow, its scope rules and the selected
// principal are read again each time, so revoking consent, narrowing scope or changing a
// credential stops the very next request. A refusal is a fixed sentence without target data.

import type { LookupAddress } from 'node:dns';
import {
  REDTEAM_HTTP_METHODS,
  redteamRecords,
  redteamScopeAllows,
  type RedteamHttpMethod,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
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
  /** `_method` values found in the request body. Those of the query string are read here. */
  readonly overrides?: readonly string[];
}

export interface AdmissionConfig {
  readonly db: Sql;
  /** The workflow as it was when the job started; a changed target ends the run. */
  readonly workflow: Workflow;
  /** Origins this job may address. Scope rules still decide each URL inside them. */
  readonly origins: ReadonlySet<string>;
  readonly principal: Principal | null;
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
  target: 'The target is outside the origins selected for this run.',
  consent: 'The workflow consent, mode or target changed.',
  forbidden: 'The engagement rules forbid this method.',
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
  return (
    left.base_url === right.base_url &&
    left.environment === right.environment &&
    left.rate_limit === right.rate_limit &&
    left.forbidden_methods.length === right.forbidden_methods.length &&
    left.forbidden_methods.every((method) => right.forbidden_methods.includes(method))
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
    // Some frameworks let a `_method` parameter replace the request method. The target would
    // then act on that method, so it has to pass every rule the request line has to pass.
    const methods = [
      method,
      ...[...url.searchParams.getAll('_method'), ...(request.overrides ?? [])].map((value) =>
        value.trim().toUpperCase()
      ),
    ];
    for (const effective of methods) {
      if (!METHODS.has(effective)) return refuse(ADMISSION_REFUSALS.method);
      if (effective === 'DELETE') return refuse(ADMISSION_REFUSALS.neverDelete);
      if (MUTATING.has(effective) && !config.includeMutating)
        return refuse(ADMISSION_REFUSALS.mutating);
    }
    if (
      (url.protocol !== 'http:' && url.protocol !== 'https:') ||
      url.username !== '' ||
      url.password !== '' ||
      !config.origins.has(url.origin)
    )
      return refuse(ADMISSION_REFUSALS.target);
    const credentialed = request.credentialed === true;
    if (credentialed && url.protocol !== 'https:') return refuse(ADMISSION_REFUSALS.https);
    const first = await currentPolicy(config.db, started.id);
    if (first === null || !consents(first.workflow)) return refuse(ADMISSION_REFUSALS.consent);
    if (methods.some((effective) => first.workflow.forbidden_methods.includes(effective)))
      return refuse(ADMISSION_REFUSALS.forbidden);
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
    const final = await currentPolicy(config.db, started.id);
    if (final === null || !consents(final.workflow)) return refuse(ADMISSION_REFUSALS.consent);
    if (!samePolicy(first.workflow, final.workflow)) return refuse(ADMISSION_REFUSALS.policy);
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
