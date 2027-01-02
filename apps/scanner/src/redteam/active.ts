// Discovery-driven active checks (`redteam.active`).
//
// One administrator-acknowledged job works through the coverage ledger of an offensive-mode
// workflow without a person approving each request. For every planned check it builds benign
// baselines, sends the non-destructive payloads of the shared catalog, and lets the deterministic
// proof predicates in @panoptes/core decide. A proven weakness becomes a candidate finding that
// waits for human review; it is never filed or confirmed here. Every request passes the
// admission gate first, so scope, DNS pinning, the shared rate limit, the request budget and
// current consent hold for each one.

import { createHash, randomBytes, randomInt } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import {
  ACTIVE_EXPOSED_FILES,
  REDTEAM_ACTIVE_CATALOG_VERSION,
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  activeBaseValue,
  activeCaseCost,
  activeCases,
  activeCheckRisk,
  activeCoverageClasses,
  activeDiscoveredSurface,
  activeExposedFileCase,
  activeFinding,
  activePoints,
  buildActiveRequest,
  confirmActiveCase,
  discoverActiveLinks,
  matchActiveLocation,
  planActiveChecks,
  redteamActiveJobSchema,
  redteamRecords,
  redteamScopeAllows,
  redteamSurfaceParamSchema,
  screenActiveCase,
  type ActiveCase,
  type ActiveDiscovered,
  type ActiveFacts,
  type ActiveObservation,
  type ActiveRandom,
  type ActiveRequestSpec,
  type ActiveTask,
  type RedteamActiveInput,
  type RedteamActiveResult,
  type RedteamActiveTechnique,
  type RedteamSurfaceParam,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { readModelKeyEncryptionKey } from '@panoptes/models';
import type { z } from 'zod';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { activeRequest, type ActiveRequest, type ActiveResponse } from './active-transport.js';
import { ADMISSION_REFUSALS, createAdmissionGate, type AdmissionGate } from './admission.js';
import { continuePipeline, endPipeline, withPipeline, type PipelineStage } from './pipeline.js';
import { redteamProbeInternals } from './probe.js';

const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;
const checkRow = redteamRecords.redteam_checks.row;

type Workflow = z.output<typeof workflowRow>;
type Scope = z.output<typeof scopeRow>;
type Principal = z.output<typeof principalRow>;
type Surface = Omit<z.output<typeof surfaceRow>, 'params'> & {
  readonly params: RedteamSurfaceParam[];
};
type Check = z.output<typeof checkRow>;

/** A stored surface with its parameters checked; a malformed parameter is left out. */
function parseSurface(row: unknown): Surface {
  const parsed = surfaceRow.parse(row);
  const params: RedteamSurfaceParam[] = [];
  for (const raw of parsed.params) {
    const param = redteamSurfaceParamSchema.safeParse(raw);
    if (param.success) params.push(param.data);
  }
  return { ...parsed, params };
}

/** A run stops starting new work after this long, well inside the scanner's job limit. */
export const ACTIVE_MAX_RUN_MS = 20 * 60_000;
const REQUEST_TIMEOUT_MS = 10_000;
/** Refusals that no later request of the same run can escape. */
const FATAL_REFUSALS: ReadonlySet<string> = new Set([
  ADMISSION_REFUSALS.cancelled,
  ADMISSION_REFUSALS.budget,
  ADMISSION_REFUSALS.consent,
  ADMISSION_REFUSALS.requester,
  ADMISSION_REFUSALS.policy,
  ADMISSION_REFUSALS.principal,
  ADMISSION_REFUSALS.https,
  ADMISSION_REFUSALS.rate,
]);

export interface RedteamActiveConfig {
  readonly request?: ActiveRequest;
  readonly resolve?: (hostname: string) => Promise<readonly LookupAddress[]>;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: ActiveRandom;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly timeoutMs?: number;
  readonly maxRunMs?: number;
  /** An additional trust root for a synthetic HTTPS target in tests. */
  readonly ca?: string | Buffer;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

const TOKEN_LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const TOKEN_CHARACTERS = `${TOKEN_LETTERS}0123456789`;

/** Unpredictable markers, so a target cannot pre-compute a response that looks like proof. */
export const cryptoActiveRandom: ActiveRandom = {
  token: () => {
    const bytes = randomBytes(8);
    let token = TOKEN_LETTERS[bytes[0]! % TOKEN_LETTERS.length]!;
    for (let index = 1; index < 8; index += 1)
      token += TOKEN_CHARACTERS[bytes[index]! % TOKEN_CHARACTERS.length]!;
    return token;
  },
  int: (min, max) => randomInt(min, max + 1),
};

interface ResponseReceipt {
  readonly probe: string;
  readonly status: number;
  readonly body_bytes: number;
  readonly body_sha256: string;
  readonly truncated: boolean;
}

type Sent =
  | { readonly ok: true; readonly response: ActiveResponse; readonly url: URL }
  | { readonly ok: false; readonly reason: string; readonly fatal: boolean };

interface Run {
  readonly db: Sql;
  readonly signal: AbortSignal;
  readonly workflow: Workflow;
  readonly scopes: readonly Scope[];
  readonly input: RedteamActiveInput;
  readonly gate: AdmissionGate;
  readonly request: ActiveRequest;
  readonly random: ActiveRandom;
  readonly now: () => Date;
  readonly timeoutMs: number;
  readonly ca: string | Buffer | undefined;
  readonly authorization: string | undefined;
  readonly principal: Principal | null;
  readonly stopAt: number;
  readonly surfaces: readonly Surface[];
  /** Realistic parameter values seen in the target's own pages, per surface. */
  readonly observed: Map<string, Map<string, string>>;
  readonly discovered: Map<string, ActiveDiscovered>;
  /** Why the run stopped early, once it has. */
  halted: string | null;
}

function resolveTarget(location: string, baseUrl: string | null): URL | null {
  if (location.includes('\0')) return null;
  let url: URL;
  try {
    if (/^https?:\/\//i.test(location)) url = new URL(location);
    else if (baseUrl === null) return null;
    else url = new URL(location, baseUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.username !== '' || url.password !== '' || url.hash !== '') return null;
  return url;
}

function surfaceOrigin(surface: Surface, baseUrl: string | null): string | null {
  return redteamProbeInternals.targetFor(surface, baseUrl)?.origin ?? null;
}

function observation(response: ActiveResponse): ActiveObservation {
  return {
    status: response.status,
    headers: response.headers,
    body: response.body,
    truncated: response.truncated,
  };
}

function receipt(probe: string, response: ActiveResponse): ResponseReceipt {
  return {
    probe,
    status: response.status,
    body_bytes: response.body_bytes,
    body_sha256: response.body_sha256,
    truncated: response.truncated,
  };
}

async function send(run: Run, spec: ActiveRequestSpec): Promise<Sent> {
  if (run.halted !== null) return { ok: false, reason: run.halted, fatal: true };
  if (performance.now() >= run.stopAt) {
    run.halted = 'The run reached its time limit.';
    return { ok: false, reason: run.halted, fatal: true };
  }
  const url = resolveTarget(spec.location, run.workflow.base_url);
  if (url === null)
    return {
      ok: false,
      reason: 'An absolute HTTP(S) target or workflow base URL is required.',
      fatal: false,
    };
  const admission = await run.gate.admit({
    url,
    method: spec.method,
    credentialed: run.authorization !== undefined,
    body: spec.body,
  });
  if (!admission.allow) {
    const fatal = FATAL_REFUSALS.has(admission.reason);
    if (fatal) run.halted = admission.reason;
    return { ok: false, reason: admission.reason, fatal };
  }
  try {
    const response = await run.request({
      url,
      addresses: admission.addresses,
      method: admission.method,
      ...(run.authorization === undefined ? {} : { authorization: run.authorization }),
      ...(spec.headers === undefined ? {} : { headers: spec.headers }),
      ...(spec.body === undefined ? {} : { body: spec.body }),
      ...(spec.content_type === undefined ? {} : { contentType: spec.content_type }),
      signal: run.signal,
      timeoutMs: run.timeoutMs,
      ...(run.ca === undefined ? {} : { ca: run.ca }),
    });
    return { ok: true, response, url };
  } catch {
    return { ok: false, reason: 'The request failed or the target refused it.', fatal: false };
  }
}

/** Learns parameter values and unmapped endpoints from a page the target itself served. */
function learn(run: Run, response: ActiveResponse, url: URL): void {
  if (!(response.headers['content-type'] ?? '').toLowerCase().includes('html')) return;
  for (const entry of discoverActiveLinks(response.body, url.toString())) {
    let known = false;
    for (const surface of run.surfaces) {
      if ((surface.method ?? 'GET') !== entry.method) continue;
      if (surfaceOrigin(surface, run.workflow.base_url) !== url.origin) continue;
      const path = matchActiveLocation(surface.location, entry.path);
      if (path === null) continue;
      known = true;
      let values = run.observed.get(surface.id);
      if (values === undefined) {
        values = new Map<string, string>();
        run.observed.set(surface.id, values);
      }
      for (const [name, value] of path)
        if (!values.has(`path:${name}`)) values.set(`path:${name}`, value);
      for (const param of entry.params) {
        const key = `${param.in}:${param.name}`;
        const declared = surface.params.some(
          (candidate) => candidate.name === param.name && candidate.in === param.in
        );
        if (declared && param.value.length > 0 && !values.has(key)) values.set(key, param.value);
      }
    }
    if (known || !run.input.discover) continue;
    if (run.discovered.size >= REDTEAM_ACTIVE_LIMITS.maxDiscoveredSurfaces) continue;
    if (!redteamScopeAllows(run.scopes, `${url.origin}${entry.path}`).allowed) continue;
    const key = `${entry.method} ${url.origin}${entry.path}`;
    if (!run.discovered.has(key)) run.discovered.set(key, entry);
  }
}

function basesFor(run: Run, surface: Surface): Map<string, string> {
  const bases = new Map<string, string>();
  const seen = run.observed.get(surface.id);
  for (const param of surface.params) {
    const key = `${param.in}:${param.name}`;
    bases.set(key, seen?.get(key) ?? activeBaseValue(param));
  }
  return bases;
}

interface Baseline {
  readonly bases: Map<string, string>;
  readonly responses: readonly ActiveResponse[];
  readonly blocked: string | null;
  readonly requests: number;
}

async function baselineFor(run: Run, surface: Surface): Promise<Baseline> {
  const bases = basesFor(run, surface);
  const spec = buildActiveRequest(surface, bases);
  const responses: ActiveResponse[] = [];
  let requests = 0;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const sent = await send(run, spec);
    if (!sent.ok) return { bases, responses, blocked: sent.reason, requests };
    requests += 1;
    responses.push(sent.response);
    learn(run, sent.response, sent.url);
  }
  const status = responses[0]!.status;
  if (status === 401 || status === 403)
    return {
      bases,
      responses,
      blocked:
        run.principal === null
          ? `The surface answered HTTP ${status} without credentials; select a test principal.`
          : `The surface answered HTTP ${status} to the selected test principal.`,
      requests,
    };
  return { bases, responses, blocked: null, requests };
}

interface CaseOutcome {
  readonly testCase: ActiveCase;
  readonly verdict: 'vulnerable' | 'resisted' | 'inconclusive' | 'blocked';
  readonly reason: string;
  readonly facts: ActiveFacts;
  readonly receipts: readonly ResponseReceipt[];
  readonly requests: number;
}

async function runCase(
  run: Run,
  surface: Surface,
  baseline: Baseline,
  testCase: ActiveCase
): Promise<CaseOutcome> {
  const baselines = baseline.responses.map(observation);
  const observations: Record<string, ActiveObservation> = {};
  const receipts: ResponseReceipt[] = [];
  let requests = 0;
  const sendProbes = async (probes: ActiveCase['primary']): Promise<string | null> => {
    for (const probe of probes) {
      const override =
        testCase.point === null || probe.value === undefined
          ? null
          : { point: testCase.point, value: probe.value };
      const sent = await send(
        run,
        buildActiveRequest(surface, baseline.bases, override, probe.headers)
      );
      if (!sent.ok) return sent.reason;
      requests += 1;
      observations[probe.id] = observation(sent.response);
      receipts.push(receipt(probe.id, sent.response));
    }
    return null;
  };
  const refusedPrimary = await sendProbes(testCase.primary);
  if (refusedPrimary !== null)
    return {
      testCase,
      verdict: 'blocked',
      reason: refusedPrimary,
      facts: {},
      receipts,
      requests,
    };
  const screening = screenActiveCase(testCase, baselines, observations);
  if (screening.outcome !== 'candidate')
    return {
      testCase,
      verdict: screening.outcome,
      reason: screening.reason,
      facts: screening.facts,
      receipts,
      requests,
    };
  const refusedConfirm = await sendProbes(testCase.confirm);
  if (refusedConfirm !== null)
    return {
      testCase,
      verdict: 'inconclusive',
      reason: `The first signal could not be reproduced: ${refusedConfirm}`,
      facts: screening.facts,
      receipts,
      requests,
    };
  const evaluation = confirmActiveCase(testCase, baselines, observations);
  return {
    testCase,
    verdict: evaluation.verdict,
    reason: evaluation.reason,
    facts: evaluation.facts,
    receipts,
    requests,
  };
}

function targetLabel(surface: Surface, baseUrl: string | null): string {
  const target = redteamProbeInternals.targetFor(surface, baseUrl);
  return target === null ? surface.location : `${target.origin}${target.pathname}`;
}

async function recordEvidence(
  run: Run,
  checkId: string | null,
  summary: string,
  requestMeta: Record<string, unknown>,
  responseMeta: Record<string, unknown>
): Promise<void> {
  const text = summary.length <= 10_000 ? summary : `${summary.slice(0, 9_997)}...`;
  await run.db`
    insert into redteam_evidence
      (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
    values
      (${run.workflow.id}, ${checkId}, 'probe', ${text}, ${run.db.json(requestMeta)},
       ${run.db.json(responseMeta)},
       ${sha256(JSON.stringify([text, requestMeta, responseMeta]))}, ${run.now()})`;
}

interface CheckChange {
  readonly status: Check['status'];
  readonly review_status: Check['review_status'];
  readonly note: string;
  readonly unblock_reason: string | null;
}

/** Compare-and-set, so a decision a person made while the run was busy is never overwritten. */
async function settleCheck(run: Run, check: Check, change: CheckChange): Promise<boolean> {
  const note = change.note.length <= 10_000 ? change.note : `${change.note.slice(0, 9_997)}...`;
  const updated = await run.db`
    update redteam_checks set status = ${change.status}, review_status = ${change.review_status},
      note = ${note}, unblock_reason = ${change.unblock_reason}, updated_at = ${run.now()}
    where id = ${check.id} and status = ${check.status} and review_status = ${check.review_status}
      and note is not distinct from ${check.note}
      and unblock_reason is not distinct from ${check.unblock_reason}
    returning id`;
  return updated.length > 0;
}

/**
 * Records one candidate per proven weakness. A repeated run does not duplicate it. A candidate
 * for a path that no surface maps has no check; it is then unique by its title in the workflow.
 */
async function recordCandidate(
  run: Run,
  check: Check | null,
  surface: Surface | null,
  outcome: CaseOutcome,
  place: { readonly method: string; readonly location: string }
): Promise<{ id: string; created: boolean }> {
  const finding = activeFinding(
    outcome.testCase,
    { verdict: 'vulnerable', reason: outcome.reason, facts: outcome.facts },
    { ...place, authenticated: run.authorization !== undefined }
  );
  const lockKey = `redteam-active:${check?.id ?? run.workflow.id}`;
  return run.db.begin('isolation level read committed', async (tx) => {
    await tx`select pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;
    const [existing] = await tx<{ id: string; review_status: string }[]>`
      select id, review_status from redteam_findings
      where workflow_id = ${run.workflow.id} and title = ${finding.title}
        and check_id is not distinct from ${check?.id ?? null}
      order by created_at desc, id desc limit 1`;
    if (
      existing !== undefined &&
      !(existing.review_status === 'rejected' && run.input.recheck) &&
      existing.review_status !== 'superseded'
    )
      return { id: existing.id, created: false };
    const now = run.now();
    const [saved] = await tx<{ id: string }[]>`
      insert into redteam_findings
        (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
         remediation, finding_id, agent_run_id, rechecked, review_status, created_at, updated_at)
      values
        (${run.workflow.id}, ${check?.id ?? null}, ${surface?.id ?? null}, ${finding.title},
         ${finding.severity}, ${finding.confidence}, ${finding.reproduction}, ${finding.impact},
         ${finding.remediation}, null, null, false, 'pending', ${now}, ${now})
      returning id`;
    if (saved === undefined) throw new Error('the candidate finding could not be stored');
    return { id: saved.id, created: true };
  });
}

function caseLabel(testCase: ActiveCase): string {
  return testCase.point === null
    ? `${testCase.technique} (${testCase.variant})`
    : `${testCase.technique} (${testCase.variant}) on ${testCase.point.in} parameter ${JSON.stringify(testCase.point.name)}`;
}

async function runTask(
  run: Run,
  task: ActiveTask,
  check: Check,
  surface: Surface,
  baselines: Map<string, Baseline>
): Promise<RedteamActiveResult> {
  const result = (
    verdict: RedteamActiveResult['verdict'],
    reason: string,
    requests: number,
    technique: RedteamActiveTechnique | null = null
  ): RedteamActiveResult => ({
    check_id: check.id,
    surface_id: surface.id,
    check_class: task.check_class,
    verdict,
    technique,
    requests,
    reason: reason.slice(0, 1000),
  });
  const meta = {
    catalog: REDTEAM_ACTIVE_CATALOG_VERSION,
    check_class: task.check_class,
    target: targetLabel(surface, run.workflow.base_url),
    method: surface.method ?? 'GET',
    principal: run.principal?.name ?? 'anonymous',
    principal_fingerprint: run.principal?.authorization_fingerprint ?? null,
  };
  let requests = 0;
  let baseline = baselines.get(surface.id);
  if (baseline === undefined) {
    baseline = await baselineFor(run, surface);
    requests += baseline.requests;
    if (baseline.blocked === null) baselines.set(surface.id, baseline);
  }
  if (baseline.blocked !== null) {
    const reason = baseline.blocked;
    if (run.halted !== null) return result('not_run', reason, requests);
    await recordEvidence(run, check.id, `Active check blocked before testing: ${reason}`, meta, {
      verdict: 'blocked',
      requests,
    });
    await settleCheck(run, check, {
      status: check.status === 'todo' || check.status === 'blocked' ? 'blocked' : check.status,
      review_status: check.review_status,
      note: `Active check blocked: ${reason}`,
      unblock_reason: reason,
    });
    return result('blocked', reason, requests);
  }
  const outcomes: CaseOutcome[] = [];
  let planned = 0;
  let unfinished: string | null = null;
  const targets = task.points.length === 0 ? [null] : task.points;
  for (const point of targets) {
    const base = point === null ? '' : (baseline.bases.get(`${point.in}:${point.name}`) ?? '');
    const cases = activeCases(task.check_class, point, base, run.random, surface.location);
    planned += cases.length;
    for (const testCase of cases) {
      if (run.halted !== null) {
        unfinished = run.halted;
        break;
      }
      if (run.gate.remaining() < activeCaseCost(testCase)) {
        unfinished = ADMISSION_REFUSALS.budget;
        run.halted = unfinished;
        break;
      }
      const outcome = await runCase(run, surface, baseline, testCase);
      requests += outcome.requests;
      // A fatal refusal ended this case early; it says nothing about the target.
      if (run.halted !== null && outcome.verdict === 'blocked') {
        unfinished = run.halted;
        break;
      }
      outcomes.push(outcome);
      if (outcome.verdict === 'vulnerable' || outcome.verdict === 'inconclusive') {
        await recordEvidence(
          run,
          check.id,
          `Active check ${caseLabel(testCase)}: ${outcome.verdict}. ${outcome.reason}`,
          {
            ...meta,
            technique: testCase.technique,
            variant: testCase.variant,
            parameter: testCase.point?.name ?? null,
            parameter_in: testCase.point?.in ?? null,
            requests: outcome.requests,
          },
          {
            verdict: outcome.verdict,
            reason: outcome.reason,
            facts: outcome.facts,
            responses: outcome.receipts,
          }
        );
      }
      // One proof per parameter is enough; its remaining cases would only repeat it.
      if (outcome.verdict === 'vulnerable') break;
    }
    if (unfinished !== null) break;
  }
  const count = (verdict: CaseOutcome['verdict']): number =>
    outcomes.filter((outcome) => outcome.verdict === verdict).length;
  const vulnerable = outcomes.filter((outcome) => outcome.verdict === 'vulnerable');
  const tally = `${outcomes.length} of ${planned} cases ran with ${requests} requests: ${count('vulnerable')} vulnerable, ${count('resisted')} resisted, ${count('inconclusive')} inconclusive, ${count('blocked')} blocked.`;
  await recordEvidence(
    run,
    check.id,
    `Active check summary for ${task.check_class}: ${tally}`,
    { ...meta, parameters: task.points.map((point) => `${point.in}:${point.name}`) },
    {
      cases: outcomes.map((outcome) => ({
        id: outcome.testCase.id,
        verdict: outcome.verdict,
        requests: outcome.requests,
      })),
      unfinished,
      requests,
    }
  );
  if (vulnerable.length > 0) {
    const titles: string[] = [];
    for (const outcome of vulnerable) {
      const candidate = await recordCandidate(run, check, surface, outcome, {
        method: surface.method ?? 'GET',
        location: surface.location,
      });
      titles.push(
        `${caseLabel(outcome.testCase)}${candidate.created ? '' : ' (already recorded)'}`
      );
    }
    await settleCheck(run, check, {
      status: check.status,
      review_status: 'pending',
      note: `Active check candidate pending human review: ${titles.join('; ')}. ${tally}`,
      unblock_reason: null,
    });
    return result('vulnerable', vulnerable[0]!.reason, requests, vulnerable[0]!.testCase.technique);
  }
  if (unfinished !== null) {
    const reason = `Stopped before every case ran: ${unfinished} ${tally}`;
    if (outcomes.length > 0)
      await settleCheck(run, check, {
        status: check.status,
        review_status: check.review_status,
        note: `Active check incomplete. ${reason}`,
        unblock_reason: check.unblock_reason,
      });
    return result(outcomes.length === 0 ? 'not_run' : 'inconclusive', reason, requests);
  }
  const untested = outcomes.filter(
    (outcome) => outcome.verdict === 'inconclusive' || outcome.verdict === 'blocked'
  );
  if (untested.length === 0) {
    const note = `Resisted ${REDTEAM_ACTIVE_CATALOG_VERSION}. ${tally} This covers the listed techniques and parameters only; it is not an application-wide verdict.`;
    // A recheck never clears an open finding; only a person closes one.
    if (check.status !== 'finding')
      await settleCheck(run, check, {
        status: 'pass',
        review_status: check.review_status,
        note,
        unblock_reason: null,
      });
    else
      await settleCheck(run, check, {
        status: check.status,
        review_status: check.review_status,
        note: `Recheck: ${note}`,
        unblock_reason: check.unblock_reason,
      });
    return result('resisted', note, requests);
  }
  const first = untested[0]!;
  const allBlocked = untested.length === outcomes.length && count('inconclusive') === 0;
  const reason = `${caseLabel(first.testCase)}: ${first.reason}`;
  await settleCheck(run, check, {
    status:
      allBlocked && (check.status === 'todo' || check.status === 'blocked')
        ? 'blocked'
        : check.status === 'blocked'
          ? 'todo'
          : check.status,
    review_status: check.review_status,
    note: `Active check needs review. ${tally} First open case: ${reason}`,
    unblock_reason: allBlocked ? first.reason : null,
  });
  return result(allBlocked ? 'blocked' : 'inconclusive', reason, requests);
}

interface Sweep {
  tested: number;
  candidates: number;
  requests: number;
}

/**
 * Requests the well-known sensitive paths that no surface maps, once per origin. A mapped path
 * is tested with its own ledger check instead, so nothing is requested twice.
 */
async function sweepExposedFiles(run: Run, origins: ReadonlySet<string>): Promise<Sweep> {
  const sweep: Sweep = { tested: 0, candidates: 0, requests: 0 };
  const base =
    run.workflow.base_url === null
      ? null
      : (resolveTarget(run.workflow.base_url, null)?.origin ?? null);
  for (const origin of origins) {
    for (const file of ACTIVE_EXPOSED_FILES) {
      if (run.halted !== null) return sweep;
      // The sweep is an exposure test like any other: the rules are read again for each path.
      const [current] = await run.db<{ forbidden_classes: string[] }[]>`
        select forbidden_classes from redteam_workflows where id = ${run.workflow.id}`;
      if (current === undefined || current.forbidden_classes.includes('exposure')) return sweep;
      if (run.gate.remaining() < 2) {
        run.halted = ADMISSION_REFUSALS.budget;
        return sweep;
      }
      const mapped = run.surfaces.some(
        (surface) =>
          surfaceOrigin(surface, run.workflow.base_url) === origin &&
          matchActiveLocation(surface.location, file.path) !== null
      );
      if (mapped) continue;
      const spec = { method: 'GET' as const, location: `${origin}${file.path}` };
      const first = await send(run, spec);
      if (!first.ok) continue;
      sweep.tested += 1;
      sweep.requests += 1;
      const testCase = activeExposedFileCase(file);
      const baseline = [observation(first.response)];
      const observations: Record<string, ActiveObservation> = {
        first: observation(first.response),
      };
      if (screenActiveCase(testCase, baseline, observations).outcome !== 'candidate') continue;
      const second = await send(run, spec);
      if (!second.ok) continue;
      sweep.requests += 1;
      observations.second = observation(second.response);
      const evaluation = confirmActiveCase(testCase, baseline, observations);
      if (evaluation.verdict !== 'vulnerable') continue;
      const outcome: CaseOutcome = {
        testCase,
        verdict: 'vulnerable',
        reason: evaluation.reason,
        facts: evaluation.facts,
        receipts: [receipt('first', first.response), receipt('second', second.response)],
        requests: 2,
      };
      const location = origin === base ? file.path : `${origin}${file.path}`;
      const saved = await recordCandidate(run, null, null, outcome, { method: 'GET', location });
      if (saved.created) sweep.candidates += 1;
      await recordEvidence(
        run,
        null,
        `Active check exposure-file (${file.id}) at ${origin}${file.path}: vulnerable. ${evaluation.reason}`,
        {
          catalog: REDTEAM_ACTIVE_CATALOG_VERSION,
          check_class: 'exposure',
          technique: 'exposure-file',
          variant: file.id,
          target: `${origin}${file.path}`,
          method: 'GET',
          principal: run.principal?.name ?? 'anonymous',
          principal_fingerprint: run.principal?.authorization_fingerprint ?? null,
          requests: 2,
        },
        { verdict: 'vulnerable', facts: evaluation.facts, responses: outcome.receipts }
      );
    }
  }
  return sweep;
}

async function storeDiscovered(run: Run): Promise<string[]> {
  const stored: string[] = [];
  for (const [key, entry] of run.discovered) {
    const draft = activeDiscoveredSurface(entry);
    const origin = key.slice(key.indexOf(' ') + 1, key.length - entry.path.length);
    const location =
      run.workflow.base_url !== null && new URL(run.workflow.base_url).origin === origin
        ? draft.location
        : `${origin}${draft.location}`;
    const now = run.now();
    const inserted = await run.db<{ id: string }[]>`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
         source_path, source_line, origin, review_status, created_at, updated_at)
      values
        (${run.workflow.id},
         ${`redteam-active:${run.workflow.id}:${sha256(JSON.stringify([entry.method, origin, draft.location]))}`},
         ${draft.kind}, ${location}, ${draft.method ?? null}, ${draft.reach},
         ${run.db.json(draft.params)}, ${draft.tags}::text[], ${draft.note ?? null},
         ${draft.source}, null, null, 'deterministic', 'pending', ${now}, ${now})
      on conflict (dedupe_key) do nothing
      returning id`;
    for (const row of inserted) stored.push(row.id);
  }
  return stored;
}

/**
 * Adds the ledger checks that full coverage needs and the planner did not derive. An existing
 * check, whatever its state, is left exactly as it is.
 */
async function ensureCoverage(
  db: Sql,
  workflow: Workflow,
  surfaces: readonly Surface[],
  checks: Map<string, Check>,
  input: RedteamActiveInput,
  now: Date
): Promise<number> {
  const wanted = new Set<string>(input.check_classes ?? REDTEAM_ACTIVE_CLASSES);
  const selected = input.surface_ids === undefined ? null : new Set(input.surface_ids);
  const existing = new Set(
    [...checks.values()].map((check) => `${check.surface_id} ${check.check_class}`)
  );
  let added = 0;
  for (const surface of surfaces) {
    if (selected !== null && !selected.has(surface.id)) continue;
    if (surface.review_status === 'pending' || surface.review_status === 'rejected') continue;
    for (const checkClass of activeCoverageClasses(surface)) {
      if (!wanted.has(checkClass) || workflow.forbidden_classes.includes(checkClass)) continue;
      if (workflow.forbidden_methods.includes(surface.method ?? 'GET')) continue;
      if (existing.has(`${surface.id} ${checkClass}`)) continue;
      const risk = activeCheckRisk(checkClass, surface);
      const rows = await db`
        insert into redteam_checks
          (workflow_id, surface_id, check_class, risk_score, priority, rationale, status, note,
           required_principals, auto_probe, review_status, created_at, updated_at)
        values
          (${workflow.id}, ${surface.id}, ${checkClass}, ${risk.risk_score}, ${risk.priority},
           ${`${checkClass}: full active coverage of ${surface.kind} ${surface.reach}${surface.method ? ` ${surface.method}` : ''}`},
           'todo', null, 'none', 'none', 'not_required', ${now}, ${now})
        on conflict (workflow_id, surface_id, check_class) do nothing
        returning *`;
      if (rows[0] === undefined) continue;
      const check = checkRow.parse(rows[0]);
      checks.set(check.id, check);
      existing.add(`${surface.id} ${checkClass}`);
      added += 1;
    }
  }
  return added;
}

export function redteamActive(config: RedteamActiveConfig = {}): JobHandler {
  const request = config.request ?? activeRequest;
  const resolve =
    config.resolve ?? ((hostname: string) => dnsLookup(hostname, { all: true, verbatim: true }));
  const now = config.now ?? ((): Date => new Date());
  const sleep =
    config.sleep ??
    ((ms: number) => new Promise<void>((resolveSleep) => setTimeout(resolveSleep, ms)));
  return async (job, ctx) => {
    const {
      pipeline,
      requested_by: requester,
      ...input
    } = readPayload(job.payload.text, redteamActiveJobSchema);
    const stage: PipelineStage = {
      workflowId: input.workflow_id,
      stage: 'active',
      principalId: input.principal_id,
      requester,
      pipeline,
    };
    return withPipeline(ctx.db, stage, async () => {
      const [rawWorkflow] =
        await ctx.db`select * from redteam_workflows where id = ${input.workflow_id}`;
      if (!rawWorkflow) return { skipped: 1 };
      const workflow = workflowRow.parse(rawWorkflow);
      if (!workflow.write_acknowledged || workflow.execution_mode !== 'offensive') {
        await endPipeline(ctx.db, stage, ADMISSION_REFUSALS.consent);
        return {
          skipped: 1,
          reason: workflow.write_acknowledged ? 'not_offensive' : 'write_not_acknowledged',
        };
      }
      const [scopeRows, surfaceRows, checkRows, principalRows] = await Promise.all([
        ctx.db`select * from redteam_scope_rules where workflow_id = ${workflow.id}`,
        ctx.db`select * from redteam_surfaces where workflow_id = ${workflow.id} order by created_at, id`,
        ctx.db`select * from redteam_checks where workflow_id = ${workflow.id}`,
        input.principal_id === undefined
          ? Promise.resolve([])
          : ctx.db`select * from redteam_principals
            where id = ${input.principal_id} and workflow_id = ${workflow.id}`,
      ]);
      const scopes = scopeRows.map((row) => scopeRow.parse(row));
      const surfaces = surfaceRows.map(parseSurface);
      const checks = new Map(
        checkRows.map((row) => {
          const check = checkRow.parse(row);
          return [check.id, check] as const;
        })
      );
      let principal: Principal | null = null;
      let authorization: string | undefined;
      if (input.principal_id !== undefined) {
        principal = principalRows[0] === undefined ? null : principalRow.parse(principalRows[0]);
        if (principal === null || principal.authorization_ciphertext === null)
          throw new Error('the selected principal is missing or has no sealed authorization');
        const key = await readModelKeyEncryptionKey(config.env ?? process.env);
        try {
          authorization = redteamProbeInternals.decryptAuthorization(principal, workflow.id, key);
        } finally {
          key?.fill(0);
        }
        if (authorization === undefined)
          throw new Error('the selected principal did not decrypt to an authorization value');
      }
      const added =
        input.coverage === 'full'
          ? await ensureCoverage(ctx.db, workflow, surfaces, checks, input, now())
          : 0;
      const plan = planActiveChecks({
        surfaces,
        checks: [...checks.values()],
        ...(input.check_classes === undefined ? {} : { classes: input.check_classes }),
        ...(input.surface_ids === undefined ? {} : { surfaceIds: input.surface_ids }),
        includeMutating: input.include_mutating,
        recheck: input.recheck,
        forbiddenClasses: workflow.forbidden_classes,
        forbiddenMethods: workflow.forbidden_methods,
      });
      const byId = new Map(surfaces.map((surface) => [surface.id, surface] as const));
      const origins = new Set<string>();
      for (const task of plan.tasks) {
        const surface = byId.get(task.surface_id);
        const origin = surface === undefined ? null : surfaceOrigin(surface, workflow.base_url);
        if (origin !== null) origins.add(origin);
      }
      const run: Run = {
        db: ctx.db,
        signal: ctx.signal,
        workflow,
        scopes,
        input,
        gate: createAdmissionGate({
          db: ctx.db,
          workflow,
          origins,
          principal,
          requester,
          includeMutating: input.include_mutating,
          maxRequests: input.max_requests,
          signal: ctx.signal,
          resolve,
          now,
          sleep,
        }),
        request,
        random: config.random ?? cryptoActiveRandom,
        now,
        timeoutMs: config.timeoutMs ?? REQUEST_TIMEOUT_MS,
        ca: config.ca,
        authorization,
        principal,
        stopAt: performance.now() + (config.maxRunMs ?? ACTIVE_MAX_RUN_MS),
        surfaces,
        observed: new Map<string, Map<string, string>>(),
        discovered: new Map<string, ActiveDiscovered>(),
        halted: null,
      };
      // The start page usually links the application's real parameter values. One request for it
      // buys realistic baselines for everything that follows.
      if (plan.tasks.length > 0 && workflow.base_url !== null) {
        const start = resolveTarget(workflow.base_url, null);
        if (start !== null && origins.has(start.origin)) {
          const sent = await send(run, {
            method: 'GET',
            location: `${start.origin}${start.pathname}`,
          });
          if (sent.ok) learn(run, sent.response, sent.url);
        }
      }
      // The sweep looks beyond the mapped surfaces, so a run restricted to selected surfaces
      // does not include it.
      const sweep =
        plan.tasks.length > 0 &&
        input.surface_ids === undefined &&
        (input.check_classes ?? ['exposure']).includes('exposure')
          ? await sweepExposedFiles(run, origins)
          : { tested: 0, candidates: 0, requests: 0 };
      const baselines = new Map<string, Baseline>();
      const results: RedteamActiveResult[] = [];
      for (const task of plan.tasks) {
        const check = checks.get(task.check_id);
        const surface = byId.get(task.surface_id);
        if (check === undefined || surface === undefined) continue;
        if (run.halted !== null || ctx.signal.aborted) {
          results.push({
            check_id: task.check_id,
            surface_id: task.surface_id,
            check_class: task.check_class,
            verdict: 'not_run',
            technique: null,
            requests: 0,
            reason: run.halted ?? ADMISSION_REFUSALS.cancelled,
          });
          continue;
        }
        const [current] = await ctx.db<{ forbidden_classes: string[] }[]>`
        select forbidden_classes from redteam_workflows where id = ${workflow.id}`;
        if (current === undefined || current.forbidden_classes.includes(task.check_class)) {
          results.push({
            check_id: task.check_id,
            surface_id: task.surface_id,
            check_class: task.check_class,
            verdict: 'not_run',
            technique: null,
            requests: 0,
            reason: 'Excluded by the engagement rules.',
          });
          continue;
        }
        results.push(await runTask(run, task, check, surface, baselines));
      }
      const ended =
        ctx.signal.aborted ||
        run.halted === ADMISSION_REFUSALS.consent ||
        run.halted === ADMISSION_REFUSALS.requester ||
        run.halted === ADMISSION_REFUSALS.cancelled ||
        run.halted === ADMISSION_REFUSALS.policy ||
        run.halted === ADMISSION_REFUSALS.principal;
      const discoveredIds = ended ? [] : await storeDiscovered(run);
      const discovered = discoveredIds.length;
      // An assessment continues with its next stage unless this one lost its authority.
      const continued = ended
        ? await endPipeline(ctx.db, stage, run.halted ?? ADMISSION_REFUSALS.cancelled)
        : await continuePipeline(ctx.db, { ...stage, discovered: discoveredIds, now: now() });
      const tally = (verdict: RedteamActiveResult['verdict']): number =>
        results.filter((entry) => entry.verdict === verdict).length;
      const summary = {
        catalog: REDTEAM_ACTIVE_CATALOG_VERSION,
        workflow_id: workflow.id,
        requests: run.gate.used(),
        max_requests: input.max_requests,
        vulnerable: tally('vulnerable'),
        resisted: tally('resisted'),
        inconclusive: tally('inconclusive'),
        blocked: tally('blocked'),
        not_run: tally('not_run'),
        skipped: plan.skipped.length,
        coverage: input.coverage,
        checks_added: added,
        exposed_files_tested: sweep.tested,
        exposed_file_candidates: sweep.candidates,
        discovered_surfaces: discovered,
        accepted_surfaces: continued.accepted_surfaces,
        next_stage: continued.next_stage,
        halted: run.halted,
      };
      await recordEvidence(
        run,
        null,
        `Active checks run: ${summary.requests} requests; ${summary.vulnerable} vulnerable, ${summary.resisted} resisted, ${summary.inconclusive} inconclusive, ${summary.blocked} blocked, ${summary.not_run} not run, ${summary.skipped} skipped; ${discovered} surfaces found for review.`,
        {
          catalog: REDTEAM_ACTIVE_CATALOG_VERSION,
          principal: principal?.name ?? 'anonymous',
          include_mutating: input.include_mutating,
          recheck: input.recheck,
          max_requests: input.max_requests,
        },
        { ...summary, skipped_reasons: plan.skipped.slice(0, 200) }
      );
      return { ...summary, results, skipped_checks: plan.skipped.slice(0, 200) };
    });
  };
}

// Exported for focused tests; none of these opens a socket.
export const redteamActiveInternals = { resolveTarget, activePoints };
