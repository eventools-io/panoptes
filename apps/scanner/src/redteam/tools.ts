// Bundled open-source tools as red-team lanes: katana for crawling (`redteam.crawl`) and nuclei
// for template and fuzzing checks (`redteam.templates`).
//
// A third-party binary sends its own requests, so it never reaches the network directly. Each run
// starts a loopback proxy that intercepts HTTPS and asks the same admission gate as the native
// checks about every single request: consent, scope, DNS pinning, the shared rate limit and the
// request budget therefore hold for the tool exactly as they do for Panoptes itself. A test
// principal's authorization is added by the proxy, so the tool never holds the credential.
// What a tool reports is untrusted: endpoints become surfaces that wait for review and matches
// become candidates that wait for review. Nothing is filed here.

import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import { mkdir, mkdtemp, readdir, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  activeBaseValue,
  activeDiscoveredSurface,
  buildActiveRequest,
  matchActiveLocation,
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_TEMPLATE_CLASS_TAGS,
  REDTEAM_TEMPLATE_PROFILE_CLASSES,
  redteamCrawlJobSchema,
  redteamForbiddenTemplateTags,
  redteamRecords,
  redteamUnenforceableTemplateClasses,
  redteamScopeAllows,
  redteamSurfaceParamSchema,
  redteamTemplatesJobSchema,
  type RedteamActiveClass,
  type RedteamRequester,
  type RedteamSurfaceParam,
  type RedteamTemplateProfile,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { readModelKeyEncryptionKey } from '@panoptes/models';
import type { z } from 'zod';
import { engineEnvironment } from '../code/engine.js';
import type { JobContext, JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { ADMISSION_REFUSALS, createAdmissionGate, type AdmissionGate } from './admission.js';
import { startEgressProxy, type EgressProxy } from './egress-proxy.js';
import {
  PipelineSettled,
  continuePipeline,
  endPipeline,
  skipStage,
  withPipeline,
  type PipelineStage,
} from './pipeline.js';
import { redteamProbeInternals } from './probe.js';
import {
  TEMPLATE_PROFILE_DIRECTORIES,
  katanaArgs,
  katanaConfig,
  nucleiActiveArgs,
  parseKatanaOutput,
  parseNucleiActiveOutput,
  type NucleiMatch,
  type ToolEndpoint,
} from './tool-formats.js';

const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;

type Workflow = z.output<typeof workflowRow>;
type Scope = z.output<typeof scopeRow>;
type Principal = z.output<typeof principalRow>;
type Surface = Omit<z.output<typeof surfaceRow>, 'params'> & {
  readonly params: RedteamSurfaceParam[];
};

export const CRAWL_TIMEOUT_MS = 12 * 60_000;
export const CRAWL_DURATION_SECONDS = 600;
/** One template run stops starting work after this long, inside the scanner's job limit. */
export const TEMPLATES_TIMEOUT_MS = 22 * 60_000;
const TOOL_OUTPUT_MAX_BYTES = 16 * 1024 * 1024;
const MAX_STORED_SURFACES = 500;
const MAX_CANDIDATES = 200;
const MAX_UNANSWERED = 20_000;
const RULES_CHANGED = 'The engagement rules changed during the run.';
/** The interception authority of one run, written into the tool's scratch home. */
export const EGRESS_CA_FILE = 'egress-ca.pem';
/** Refusals after which a tool would only spin: the run ends and its output is dropped. */
const ENDING_REFUSALS: ReadonlySet<string> = new Set([
  ADMISSION_REFUSALS.cancelled,
  ADMISSION_REFUSALS.consent,
  ADMISSION_REFUSALS.requester,
  ADMISSION_REFUSALS.policy,
  ADMISSION_REFUSALS.principal,
]);

export interface ToolRun {
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd: string;
  /** Where the tool may write its own files (HOME and TMPDIR). */
  readonly home: string;
  readonly timeoutMs: number;
  readonly signal: AbortSignal;
}

export interface ToolExit {
  readonly kind: 'exited' | 'missing' | 'timed_out' | 'aborted' | 'killed' | 'oversize';
  readonly code?: number;
  /** Everything the tool printed before it ended, also when it was stopped. */
  readonly stdout: string;
}

/**
 * Runs a bundled tool in its own process group with the small engine environment (no database
 * URL, no token). Unlike the scan engines, what it printed before a time limit is kept: a crawl
 * or a template run that was cut short still found what it found. Standard error is discarded.
 */
export function runTool(run: ToolRun): Promise<ToolExit> {
  return new Promise((resolve) => {
    if (run.signal.aborted) {
      resolve({ kind: 'aborted', stdout: '' });
      return;
    }
    let settled = false;
    let reason: 'timed_out' | 'aborted' | 'oversize' | undefined;
    const chunks: Buffer[] = [];
    let bytes = 0;
    const child = spawn(run.command, [...run.args], {
      cwd: run.cwd,
      env: engineEnvironment(run.home),
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });
    const killGroup = (): void => {
      if (child.pid === undefined) return;
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        // The group is already gone.
      }
    };
    const stop = (why: 'timed_out' | 'aborted' | 'oversize'): void => {
      reason ??= why;
      killGroup();
    };
    const timer = setTimeout(() => stop('timed_out'), run.timeoutMs);
    const onAbort = (): void => stop('aborted');
    run.signal.addEventListener('abort', onAbort, { once: true });
    const finish = (kind: ToolExit['kind'], code?: number): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run.signal.removeEventListener('abort', onAbort);
      const stdout = Buffer.concat(chunks, bytes).toString('utf8');
      resolve(code === undefined ? { kind, stdout } : { kind, code, stdout });
    };
    child.stdout.on('data', (chunk: Buffer) => {
      if (reason !== undefined) return;
      if (bytes + chunk.length > TOOL_OUTPUT_MAX_BYTES) {
        stop('oversize');
        return;
      }
      chunks.push(chunk);
      bytes += chunk.length;
    });
    child.stderr.resume();
    child.on('error', (error) => {
      const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';
      finish(missing ? 'missing' : 'killed');
    });
    child.on('close', (code) => {
      killGroup();
      if (reason !== undefined) finish(reason);
      else if (code === null) finish('killed');
      else finish('exited', code);
    });
  });
}

export interface RedteamToolConfig {
  readonly scratchDir: string;
  readonly katanaBin?: string;
  readonly nucleiBin?: string;
  /** The root of the bundled template snapshot. */
  readonly templatesRoot?: string;
  readonly resolve?: (hostname: string) => Promise<readonly LookupAddress[]>;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly run?: (run: ToolRun) => Promise<ToolExit>;
  /** An additional trust root for a synthetic HTTPS target in tests. */
  readonly upstreamCa?: string | Buffer;
  readonly templatesTimeoutMs?: number;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function parseSurface(row: unknown): Surface {
  const parsed = surfaceRow.parse(row);
  const params: RedteamSurfaceParam[] = [];
  for (const raw of parsed.params) {
    const param = redteamSurfaceParamSchema.safeParse(raw);
    if (param.success) params.push(param.data);
  }
  return { ...parsed, params };
}

interface Lane {
  readonly db: Sql;
  readonly workflow: Workflow;
  readonly scopes: readonly Scope[];
  readonly surfaces: readonly Surface[];
  readonly origins: ReadonlySet<string>;
  readonly principal: Principal | null;
  readonly gate: AdmissionGate;
  readonly proxy: EgressProxy;
  readonly signal: AbortSignal;
  readonly home: string;
  readonly refusals: Map<string, number>;
  /** Targets the proxy did not forward. A match there read the proxy's own answer. */
  readonly unanswered: Set<string>;
  readonly now: () => Date;
  ended(): string | null;
  /**
   * Sets what the running tool depends on in the engagement rules. Each admitted request calls
   * it with the classes forbidden right now; a sentence it returns ends the run with that reason.
   */
  watchRules(check: ((forbidden: readonly string[]) => string | null) | null): void;
  close(): Promise<void>;
}

interface LaneInput {
  readonly workflow_id: string;
  readonly principal_id?: string | undefined;
  readonly requested_by: RedteamRequester | undefined;
  readonly max_requests: number;
  readonly include_mutating: boolean;
}

type Opened = { readonly lane: Lane } | { readonly skipped: string };

/** Loads the workflow and opens the proxy that all of one tool run's traffic must pass. */
async function openLane(
  ctx: JobContext,
  input: LaneInput,
  config: RedteamToolConfig
): Promise<Opened> {
  const [rawWorkflow] =
    await ctx.db`select * from redteam_workflows where id = ${input.workflow_id}`;
  if (!rawWorkflow) return { skipped: 'workflow_missing' };
  const workflow = workflowRow.parse(rawWorkflow);
  if (!workflow.write_acknowledged) return { skipped: 'write_not_acknowledged' };
  if (workflow.execution_mode !== 'offensive') return { skipped: 'not_offensive' };
  const [scopeRows, surfaceRows, principalRows] = await Promise.all([
    ctx.db`select * from redteam_scope_rules where workflow_id = ${workflow.id}`,
    ctx.db`select * from redteam_surfaces where workflow_id = ${workflow.id} order by created_at, id`,
    input.principal_id === undefined
      ? Promise.resolve([])
      : ctx.db`select * from redteam_principals
          where id = ${input.principal_id} and workflow_id = ${workflow.id}`,
  ]);
  const scopes = scopeRows.map((row) => scopeRow.parse(row));
  const surfaces = surfaceRows.map(parseSurface);
  const origins = new Set<string>();
  const consider = (url: URL | null): void => {
    if (url === null) return;
    if (
      redteamScopeAllows(scopes, `${url.origin}/`).allowed ||
      redteamScopeAllows(scopes, url.toString()).allowed
    )
      origins.add(url.origin);
  };
  if (workflow.base_url !== null) {
    try {
      consider(new URL(workflow.base_url));
    } catch {
      // A malformed base URL names no origin.
    }
  }
  for (const surface of surfaces) {
    if (surface.review_status === 'pending' || surface.review_status === 'rejected') continue;
    if (surface.kind !== 'route' && surface.kind !== 'service') continue;
    consider(redteamProbeInternals.targetFor(surface, workflow.base_url));
  }
  if (origins.size === 0) throw new Error('no in-scope HTTP origin is available for this run');
  let principal: Principal | null = null;
  let authorization: string | undefined;
  if (input.principal_id !== undefined) {
    principal = principalRows[0] === undefined ? null : principalRow.parse(principalRows[0]);
    if (principal === null || principal.authorization_ciphertext === null)
      throw new Error('the selected principal is missing or has no sealed authorization');
    if ([...origins].some((origin) => !origin.startsWith('https://')))
      throw new Error('a principal can be used only when every selected origin is HTTPS');
    const key = await readModelKeyEncryptionKey(config.env ?? process.env);
    try {
      authorization = redteamProbeInternals.decryptAuthorization(principal, workflow.id, key);
    } finally {
      key?.fill(0);
    }
    if (authorization === undefined)
      throw new Error('the selected principal did not decrypt to an authorization value');
  }
  const stop = new AbortController();
  const signal = AbortSignal.any([ctx.signal, stop.signal]);
  const now = config.now ?? ((): Date => new Date());
  const gate = createAdmissionGate({
    db: ctx.db,
    workflow,
    origins,
    principal,
    requester: input.requested_by,
    includeMutating: input.include_mutating,
    maxRequests: input.max_requests,
    signal,
    resolve:
      config.resolve ?? ((hostname: string) => dnsLookup(hostname, { all: true, verbatim: true })),
    now,
    sleep:
      config.sleep ??
      ((ms: number) => new Promise<void>((resolveSleep) => setTimeout(resolveSleep, ms))),
  });
  const refusals = new Map<string, number>();
  const unanswered = new Set<string>();
  let ended: string | null = null;
  let rules: ((forbidden: readonly string[]) => string | null) | null = null;
  const proxy = await startEgressProxy({
    signal,
    token: randomBytes(24).toString('base64url'),
    ...(config.upstreamCa === undefined ? {} : { upstreamCa: config.upstreamCa }),
    onReceipt: (receipt) => {
      if (receipt.outcome === 'forwarded' || receipt.origin === '') return;
      if (unanswered.size < MAX_UNANSWERED) unanswered.add(`${receipt.origin}${receipt.path}`);
    },
    admit: async ({ url, method }) => {
      const admission = await gate.admit({
        url,
        method,
        credentialed: authorization !== undefined,
      });
      if (!admission.allow) {
        refusals.set(admission.reason, (refusals.get(admission.reason) ?? 0) + 1);
        if (ENDING_REFUSALS.has(admission.reason) && ended === null) {
          ended = admission.reason;
          stop.abort();
        }
        return { allow: false, reason: admission.reason };
      }
      // The rules may have changed since the tool was started with its fixed arguments.
      const veto = rules?.(admission.forbiddenClasses) ?? null;
      if (veto !== null) {
        refusals.set(veto, (refusals.get(veto) ?? 0) + 1);
        if (ended === null) {
          ended = veto;
          stop.abort();
        }
        return { allow: false, reason: veto };
      }
      return {
        allow: true,
        addresses: admission.addresses,
        ...(authorization === undefined ? {} : { headers: { authorization } }),
      };
    },
  });
  let home: string;
  try {
    await mkdir(config.scratchDir, { recursive: true });
    home = await mkdtemp(path.join(config.scratchDir, 'redteam-tool-'));
    // For a tool that verifies TLS: the authority that signs this run's intercepted connections.
    await writeFile(path.join(home, EGRESS_CA_FILE), proxy.caCertPem, { mode: 0o600 });
  } catch (error) {
    await proxy.close();
    throw error;
  }
  return {
    lane: {
      db: ctx.db,
      workflow,
      scopes,
      surfaces,
      origins,
      principal,
      gate,
      proxy,
      signal,
      home,
      refusals,
      unanswered,
      now,
      ended: () => ended,
      watchRules: (check) => {
        rules = check;
      },
      close: async () => {
        await proxy.close();
        await rm(home, { recursive: true, force: true });
      },
    },
  };
}

/**
 * Records, where the operator will see it, that a run could not start, and returns the error
 * to throw. A job that only failed would otherwise leave the workflow silent about why. A stage
 * of an assessment that cannot start does not end the chain: the stage after it does not need
 * this tool.
 */
async function unavailable(
  ctx: JobContext,
  stage: PipelineStage,
  tool: 'katana' | 'nuclei',
  message: string
): Promise<Error> {
  const workflowId = stage.workflowId;
  const lane = tool === 'katana' ? 'Crawl with katana' : 'Template run with nuclei';
  const summary = `${lane} could not start: ${message}.`;
  try {
    await ctx.db`
      insert into redteam_evidence
        (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
      select id, null, 'probe', ${summary}, ${ctx.db.json({ tool })},
        ${ctx.db.json({ started: false })}, ${sha256(summary)}, now()
      from redteam_workflows where id = ${workflowId}`;
  } catch {
    // The job error below still reports the cause.
  }
  try {
    await skipStage(ctx.db, { ...stage, discovered: [], now: new Date() });
  } catch {
    // The chain ends here; the job error below still reports the cause.
  }
  return new PipelineSettled(message);
}

function exitLabel(exit: ToolExit): string {
  return exit.kind === 'exited' ? `exited ${exit.code ?? 0}` : exit.kind;
}

async function recordEvidence(
  lane: Lane,
  summary: string,
  requestMeta: Record<string, unknown>,
  responseMeta: Record<string, unknown>
): Promise<void> {
  await lane.db`
    insert into redteam_evidence
      (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
    values
      (${lane.workflow.id}, null, 'probe', ${summary.slice(0, 10_000)},
       ${lane.db.json(requestMeta)}, ${lane.db.json(responseMeta)},
       ${sha256(JSON.stringify([summary, requestMeta, responseMeta]))}, ${lane.now()})`;
}

function traffic(lane: Lane): Record<string, unknown> {
  const stats = lane.proxy.stats();
  return {
    requests: lane.gate.used(),
    forwarded: stats.forwarded,
    refused: stats.refused,
    failed: stats.failed,
    refusal_reasons: Object.fromEntries(lane.refusals),
    principal: lane.principal?.name ?? 'anonymous',
    principal_fingerprint: lane.principal?.authorization_fingerprint ?? null,
  };
}

function knownSurface(
  lane: Lane,
  entry: { method: string; origin: string; path: string }
): Surface | undefined {
  return lane.surfaces.find((surface) => {
    if ((surface.method ?? 'GET') !== entry.method) return false;
    const target = redteamProbeInternals.targetFor(surface, lane.workflow.base_url);
    if (target === null || target.origin !== entry.origin) return false;
    return matchActiveLocation(surface.location, entry.path) !== null;
  });
}

async function storeEndpoints(lane: Lane, endpoints: readonly ToolEndpoint[]): Promise<string[]> {
  const base = lane.workflow.base_url === null ? null : new URL(lane.workflow.base_url).origin;
  const stored: string[] = [];
  for (const entry of endpoints) {
    if (stored.length >= MAX_STORED_SURFACES) break;
    if (!lane.origins.has(entry.origin)) continue;
    if (!redteamScopeAllows(lane.scopes, `${entry.origin}${entry.path}`).allowed) continue;
    if (knownSurface(lane, entry) !== undefined) continue;
    const draft = activeDiscoveredSurface({
      method: entry.method,
      path: entry.path,
      params: entry.params,
    });
    const now = lane.now();
    const inserted = await lane.db<{ id: string }[]>`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
         source_path, source_line, origin, review_status, created_at, updated_at)
      values
        (${lane.workflow.id},
         ${`redteam-active:${lane.workflow.id}:${sha256(JSON.stringify([entry.method, entry.origin, draft.location]))}`},
         'route', ${entry.origin === base ? draft.location : `${entry.origin}${draft.location}`},
         ${entry.method}, 'unknown', ${lane.db.json(draft.params)},
         ${['discovered', 'katana']}::text[],
         'Found by the katana crawler. Review before testing.', 'katana', null, null,
         'deterministic', 'pending', ${now}, ${now})
      on conflict (dedupe_key) do nothing
      returning id`;
    for (const row of inserted) stored.push(row.id);
  }
  return stored;
}

/** Concrete, in-scope GET URLs for the reviewed surfaces, with benign parameter values. */
function surfaceUrls(lane: Lane, parameterised: boolean): string[] {
  const urls = new Set<string>();
  for (const surface of lane.surfaces) {
    if (surface.review_status === 'pending' || surface.review_status === 'rejected') continue;
    if (surface.kind !== 'route' || (surface.method ?? 'GET') !== 'GET') continue;
    const bases = new Map<string, string>();
    for (const param of surface.params)
      bases.set(`${param.in}:${param.name}`, activeBaseValue(param));
    const spec = buildActiveRequest(surface, bases);
    if (parameterised && !spec.location.includes('?')) continue;
    let url: URL;
    try {
      url = /^https?:\/\//i.test(spec.location)
        ? new URL(spec.location)
        : new URL(spec.location, lane.workflow.base_url ?? undefined);
    } catch {
      continue;
    }
    if (!lane.origins.has(url.origin)) continue;
    if (!redteamScopeAllows(lane.scopes, url.toString()).allowed) continue;
    urls.add(url.toString());
    if (urls.size >= 2000) break;
  }
  return [...urls];
}

export function redteamCrawl(config: RedteamToolConfig): JobHandler {
  const run = config.run ?? runTool;
  return async (job, ctx) => {
    const {
      pipeline,
      requested_by: requester,
      ...input
    } = readPayload(job.payload.text, redteamCrawlJobSchema);
    const stage: PipelineStage = {
      workflowId: input.workflow_id,
      stage: 'crawl',
      principalId: input.principal_id,
      requester,
      pipeline,
    };
    return withPipeline(ctx.db, stage, async () => {
      const katanaBin = config.katanaBin;
      if (katanaBin === undefined)
        throw await unavailable(
          ctx,
          stage,
          'katana',
          'the katana binary is not configured for this scanner'
        );
      const opened = await openLane(
        ctx,
        { ...input, include_mutating: false, requested_by: requester },
        config
      );
      if ('skipped' in opened) {
        await endPipeline(ctx.db, stage, ADMISSION_REFUSALS.consent);
        return { skipped: 1, reason: opened.skipped };
      }
      const lane = opened.lane;
      try {
        const seeds = new Set<string>([...lane.origins].map((origin) => `${origin}/`));
        for (const url of surfaceUrls(lane, false)) seeds.add(url);
        const listFile = path.join(lane.home, 'seeds.txt');
        await writeFile(listFile, `${[...seeds].slice(0, 500).join('\n')}\n`, { mode: 0o600 });
        const configFile = path.join(lane.home, 'katana.yaml');
        await writeFile(configFile, katanaConfig(lane.proxy.url), { mode: 0o600 });
        const exit = await run({
          command: katanaBin,
          args: katanaArgs({
            listFile,
            configFile,
            origins: [...lane.origins],
            depth: input.depth,
            maxPages: Math.min(input.max_requests, 2000),
            durationSeconds: CRAWL_DURATION_SECONDS,
            rate: lane.workflow.rate_limit,
          }),
          cwd: lane.home,
          home: lane.home,
          timeoutMs: CRAWL_TIMEOUT_MS,
          signal: lane.signal,
        });
        if (exit.kind === 'missing')
          throw await unavailable(ctx, stage, 'katana', 'the katana binary is not installed');
        const ended = lane.ended();
        const parsed = parseKatanaOutput(ended === null ? exit.stdout : '');
        const storedIds = ended === null ? await storeEndpoints(lane, parsed.items) : [];
        const stored = storedIds.length;
        const continued =
          ended === null && !lane.signal.aborted
            ? await continuePipeline(lane.db, { ...stage, discovered: storedIds, now: lane.now() })
            : await endPipeline(lane.db, stage, ended ?? ADMISSION_REFUSALS.cancelled);
        const summary = {
          tool: 'katana',
          workflow_id: lane.workflow.id,
          exit: exitLabel(exit),
          halted: ended,
          endpoints: parsed.items.length,
          output_lines: parsed.lines,
          output_malformed: parsed.malformed,
          output_truncated: parsed.truncated,
          surfaces_for_review: stored,
          accepted_surfaces: continued.accepted_surfaces,
          next_stage: continued.next_stage,
          ...traffic(lane),
        };
        await recordEvidence(
          lane,
          `Crawl with katana: ${lane.gate.used()} requests, ${parsed.items.length} endpoints seen, ${stored} new surfaces stored for review.`,
          {
            tool: 'katana',
            depth: input.depth,
            max_requests: input.max_requests,
            seeds: seeds.size,
          },
          summary
        );
        return summary;
      } finally {
        await lane.close();
      }
    });
  };
}

/** The class of the native catalog that a template's tags name, if any. */
function nativeClass(match: NucleiMatch): RedteamActiveClass | null {
  for (const checkClass of REDTEAM_ACTIVE_CLASSES) {
    if (checkClass === 'exposure') continue;
    const tags = REDTEAM_TEMPLATE_CLASS_TAGS[checkClass] ?? [];
    if (tags.some((tag) => match.tags.includes(tag))) return checkClass;
  }
  return null;
}

/** The engagement rules as they are now, not as they were when the run started. */
async function forbiddenClasses(lane: Lane): Promise<string[] | null> {
  const [current] = await lane.db<{ forbidden_classes: string[] }[]>`
    select forbidden_classes from redteam_workflows where id = ${lane.workflow.id}`;
  return current?.forbidden_classes ?? null;
}

function candidateFor(
  match: NucleiMatch,
  label: string,
  caution: string | null
): {
  title: string;
  severity: NucleiMatch['severity'];
  reproduction: string;
  impact: string;
  remediation: string;
} {
  const where = `${match.origin}${match.path}`;
  const lines = [
    `Nuclei template ${match.template_id} (${match.severity}) matched at ${where}.`,
    match.matcher === null ? null : `Matcher: ${match.matcher}.`,
    match.parameter === null ? null : `Fuzzed parameter: ${match.parameter}.`,
    match.tags.length === 0 ? null : `Template tags: ${match.tags.join(', ')}.`,
    `Template group: ${label}. Run the same template against this URL to reproduce.`,
    caution,
    'A template match is evidence to verify, not a confirmed weakness. Raw requests and responses were not stored.',
  ].filter((line): line is string => line !== null);
  return {
    title: `${match.name} at ${where}`.slice(0, 500),
    severity: match.severity,
    reproduction: lines.join('\n').slice(0, 10_000),
    impact: (match.description ?? 'See the template reference for the impact of this match.').slice(
      0,
      10_000
    ),
    remediation: (
      match.remediation ??
      'Confirm the match, then remove or restrict the exposed resource, or apply the vendor fix the template references.'
    ).slice(0, 10_000),
  };
}

interface Stored {
  created: number;
  existing: number;
  informational: number;
  foreign: number;
  unanswered: number;
  corroborated: number;
  excluded: number;
}

async function storeMatches(
  lane: Lane,
  matches: readonly NucleiMatch[],
  label: string,
  totals: Stored,
  forbiddenTags: readonly string[]
): Promise<void> {
  for (const match of matches) {
    // The tool cannot tell the proxy's refusal from the target's answer. A match on a request
    // that never reached the target says nothing about the target.
    if (lane.unanswered.has(`${match.origin}${match.path}`)) {
      totals.unanswered += 1;
      continue;
    }
    if (match.severity === 'info') {
      totals.informational += 1;
      continue;
    }
    if (
      !lane.origins.has(match.origin) ||
      !redteamScopeAllows(lane.scopes, `${match.origin}${match.path}`).allowed
    ) {
      totals.foreign += 1;
      continue;
    }
    if (totals.created >= MAX_CANDIDATES) break;
    // A template that a forbidden class names is not reported, even if its own tags got it run.
    if (forbiddenTags.some((tag) => match.tags.includes(tag))) {
      totals.excluded += 1;
      continue;
    }
    const surface = knownSurface(lane, { method: 'GET', origin: match.origin, path: match.path });
    const checkClass = nativeClass(match);
    let caution: string | null = null;
    if (surface !== undefined && checkClass !== null) {
      const [native] = await lane.db<{ status: string; note: string | null; proven: boolean }[]>`
        select c.status, c.note, exists (
          select 1 from redteam_findings f
          where f.check_id = c.id and f.review_status in ('pending', 'accepted')
        ) as proven
        from redteam_checks c
        where c.surface_id = ${surface.id} and c.check_class = ${checkClass}`;
      // The native catalog already proved this class here with its own reproduction. A second,
      // weaker candidate for the same weakness would only add review work.
      if (native?.proven === true) {
        totals.corroborated += 1;
        continue;
      }
      if (native?.status === 'pass' && (native.note ?? '').startsWith('Resisted'))
        caution =
          'Caution: the native active check for this class on this surface resisted, with a baseline control. Verify before accepting.';
    }
    // The sweep of well-known sensitive paths proves an exposed file by its content. A template
    // that matches the same path describes the same file under another name.
    const base = lane.workflow.base_url === null ? null : new URL(lane.workflow.base_url).origin;
    const sweptAs = [` at GET ${match.origin}${match.path}`];
    if (match.origin === base) sweptAs.push(` at GET ${match.path}`);
    const [swept] = await lane.db<{ proven: boolean }[]>`
      select exists (
        select 1 from redteam_findings
        where workflow_id = ${lane.workflow.id} and check_id is null
          and review_status in ('pending', 'accepted')
          and reproduction like '%, technique exposure-file (%'
          and right(title, char_length(suffix)) = suffix
      ) as proven
      from unnest(${sweptAs}::text[]) as suffix
      order by proven desc limit 1`;
    if (swept?.proven === true) {
      totals.corroborated += 1;
      continue;
    }
    const candidate = candidateFor(match, label, caution);
    const saved = await lane.db.begin('isolation level read committed', async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`redteam-active:${lane.workflow.id}`}, 0))`;
      const [prior] = await tx<{ id: string }[]>`
        select id from redteam_findings
        where workflow_id = ${lane.workflow.id} and check_id is null and title = ${candidate.title}
          and review_status <> 'superseded' limit 1`;
      if (prior !== undefined) return false;
      const now = lane.now();
      await tx`
        insert into redteam_findings
          (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
           remediation, finding_id, agent_run_id, rechecked, review_status, created_at, updated_at)
        values
          (${lane.workflow.id}, null, ${surface?.id ?? null}, ${candidate.title},
           ${candidate.severity}, 'likely', ${candidate.reproduction}, ${candidate.impact},
           ${candidate.remediation}, null, null, false, 'pending', ${now}, ${now})`;
      return true;
    });
    if (saved) totals.created += 1;
    else totals.existing += 1;
  }
}

async function directoryExists(directory: string): Promise<boolean> {
  try {
    return (await stat(directory)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Splits a profile into groups that each fit one tool invocation. A profile that is organised
 * only in subdirectories (known vulnerabilities by year, for example) yields one group per
 * subdirectory, newest first; any other profile is one group.
 */
async function templateGroups(root: string, profile: RedteamTemplateProfile): Promise<string[]> {
  const relative = TEMPLATE_PROFILE_DIRECTORIES[profile];
  const entries = await readdir(path.join(root, relative), { withFileTypes: true });
  const direct = entries.some((entry) => entry.isFile() && /\.ya?ml$/i.test(entry.name));
  const directories = entries
    .filter((entry) => entry.isDirectory() && /^[A-Za-z0-9._-]{1,100}$/.test(entry.name))
    .map((entry) => entry.name)
    .sort((left, right) => right.localeCompare(left));
  if (direct || directories.length === 0 || profile === 'dast') return [relative];
  return directories.map((name) => `${relative}/${name}`);
}

/** The groups an earlier, unfinished run of the same profiles already completed. */
async function completedGroups(lane: Lane, profiles: readonly string[]): Promise<Set<string>> {
  const rows = await lane.db<{ response_meta: unknown }[]>`
    select response_meta from redteam_evidence
    where workflow_id = ${lane.workflow.id} and check_id is null
      and request_meta ->> 'tool' = 'nuclei'
    order by created_at desc, id desc limit 1`;
  const meta = rows[0]?.response_meta;
  if (typeof meta !== 'object' || meta === null) return new Set();
  const progress = meta as {
    profiles?: unknown;
    completed_groups?: unknown;
    remaining_groups?: unknown;
  };
  const same =
    Array.isArray(progress.profiles) &&
    progress.profiles.length === profiles.length &&
    progress.profiles.every((profile, index) => profile === profiles[index]);
  if (!same || progress.remaining_groups === 0 || !Array.isArray(progress.completed_groups))
    return new Set();
  return new Set(
    progress.completed_groups.filter((group): group is string => typeof group === 'string')
  );
}

export function redteamTemplates(config: RedteamToolConfig): JobHandler {
  const run = config.run ?? runTool;
  return async (job, ctx) => {
    const {
      pipeline,
      requested_by: requester,
      ...input
    } = readPayload(job.payload.text, redteamTemplatesJobSchema);
    const stage: PipelineStage = {
      workflowId: input.workflow_id,
      stage: 'templates',
      principalId: input.principal_id,
      requester,
      pipeline,
    };
    return withPipeline(ctx.db, stage, async () => {
      const fail = (message: string): Promise<Error> => unavailable(ctx, stage, 'nuclei', message);
      const nucleiBin = config.nucleiBin;
      if (nucleiBin === undefined)
        throw await fail('the nuclei binary is not configured for this scanner');
      const root = config.templatesRoot?.replace(/\/+$/, '');
      if (root === undefined || !(await directoryExists(root)))
        throw await fail('the template snapshot is not installed in this scanner');
      for (const profile of input.profiles)
        if (!(await directoryExists(path.join(root, TEMPLATE_PROFILE_DIRECTORIES[profile]))))
          throw await fail('a selected template profile is not part of the installed snapshot');
      const opened = await openLane(ctx, { ...input, requested_by: requester }, config);
      if ('skipped' in opened) {
        await endPipeline(ctx.db, stage, ADMISSION_REFUSALS.consent);
        return { skipped: 1, reason: opened.skipped };
      }
      const lane = opened.lane;
      try {
        const proxyFile = path.join(lane.home, 'proxy.txt');
        await writeFile(proxyFile, `${lane.proxy.url}\n`, { mode: 0o600 });
        const groups: { profile: RedteamTemplateProfile; directory: string }[] = [];
        for (const profile of input.profiles)
          for (const directory of await templateGroups(root, profile))
            groups.push({ profile, directory });
        // A profile too large for one time-boxed job continues where the last run stopped.
        const done = await completedGroups(lane, input.profiles);
        const origins = [...lane.origins];
        const fuzzTargets = input.profiles.includes('dast') ? surfaceUrls(lane, true) : [];
        const originsFile = path.join(lane.home, 'origins.txt');
        const fuzzFile = path.join(lane.home, 'fuzz.txt');
        await writeFile(originsFile, `${origins.join('\n')}\n`, { mode: 0o600 });
        await writeFile(fuzzFile, `${fuzzTargets.join('\n')}\n`, { mode: 0o600 });
        const totals: Stored = {
          created: 0,
          existing: 0,
          informational: 0,
          foreign: 0,
          unanswered: 0,
          corroborated: 0,
          excluded: 0,
        };
        const completed = [...done].filter((group) =>
          groups.some((entry) => entry.directory === group)
        );
        const exits: string[] = [];
        const excluded: string[] = [];
        let matches = 0;
        let malformed = 0;
        let stopped: string | null = null;
        const stopAt = performance.now() + (config.templatesTimeoutMs ?? TEMPLATES_TIMEOUT_MS);
        for (const group of groups) {
          if (done.has(group.directory)) continue;
          if (lane.ended() !== null || lane.signal.aborted) break;
          const remainingMs = stopAt - performance.now();
          if (remainingMs < 15_000) {
            stopped = 'The run reached its time limit.';
            break;
          }
          if (lane.gate.remaining() === 0) {
            stopped = ADMISSION_REFUSALS.budget;
            break;
          }
          // The engagement rules are read again for each group. A class forbidden since the run
          // was queued is neither run as a profile nor reached through its tags.
          const forbidden = await forbiddenClasses(lane);
          const profileClass = REDTEAM_TEMPLATE_PROFILE_CLASSES[group.profile];
          if (
            forbidden === null ||
            (profileClass !== null && forbidden.includes(profileClass)) ||
            redteamUnenforceableTemplateClasses(forbidden).length > 0
          ) {
            exits.push(`${group.directory}: excluded by the engagement rules`);
            excluded.push(group.directory);
            continue;
          }
          // The tool gets its exclusions once, as arguments. If the rules change while it runs,
          // the next request ends it; nothing it found under the old rules is stored.
          const startedWith = redteamForbiddenTemplateTags(forbidden).join(',');
          lane.watchRules((now) =>
            (profileClass !== null && now.includes(profileClass)) ||
            redteamUnenforceableTemplateClasses(now).length > 0 ||
            redteamForbiddenTemplateTags(now).join(',') !== startedWith
              ? RULES_CHANGED
              : null
          );
          const dast = group.profile === 'dast';
          if (dast && fuzzTargets.length === 0) {
            exits.push(`${group.directory}: no parameterised target`);
            completed.push(group.directory);
            continue;
          }
          const exit = await run({
            command: nucleiBin,
            args: nucleiActiveArgs({
              listFile: dast ? fuzzFile : originsFile,
              templatesRoot: root,
              directories: [group.directory],
              dast,
              proxyFile,
              rate: lane.workflow.rate_limit,
              includeIntrusive: input.include_mutating,
              forbiddenTags: redteamForbiddenTemplateTags(forbidden),
            }),
            cwd: lane.home,
            home: lane.home,
            timeoutMs: remainingMs,
            signal: lane.signal,
          });
          lane.watchRules(null);
          if (exit.kind === 'missing') throw await fail('the nuclei binary is not installed');
          exits.push(`${group.directory}: ${exitLabel(exit)}`);
          if (lane.ended() !== null) break;
          // Read the rules once more before anything is stored.
          const after = await forbiddenClasses(lane);
          if (
            after === null ||
            (profileClass !== null && after.includes(profileClass)) ||
            redteamForbiddenTemplateTags(after).join(',') !== startedWith
          ) {
            stopped = RULES_CHANGED;
            break;
          }
          const parsed = parseNucleiActiveOutput(exit.stdout);
          malformed += parsed.malformed;
          matches += parsed.items.length;
          await storeMatches(
            lane,
            parsed.items,
            group.directory,
            totals,
            redteamForbiddenTemplateTags(after)
          );
          // A group counts as covered only when the tool ran it to the end inside the budget.
          const exhausted = (lane.refusals.get(ADMISSION_REFUSALS.budget) ?? 0) > 0;
          if (exit.kind === 'exited' && !exhausted) completed.push(group.directory);
          else {
            stopped =
              exit.kind === 'timed_out'
                ? 'The run reached its time limit.'
                : exhausted
                  ? ADMISSION_REFUSALS.budget
                  : `The tool ended early (${exitLabel(exit)}).`;
            break;
          }
        }
        const continued =
          lane.ended() === null && !lane.signal.aborted
            ? await continuePipeline(lane.db, { ...stage, discovered: [], now: lane.now() })
            : await endPipeline(lane.db, stage, lane.ended() ?? ADMISSION_REFUSALS.cancelled);
        const remaining = groups.filter(
          (entry) => !completed.includes(entry.directory) && !excluded.includes(entry.directory)
        ).length;
        const summary = {
          tool: 'nuclei',
          workflow_id: lane.workflow.id,
          profiles: input.profiles,
          exits,
          halted: lane.ended(),
          stopped,
          completed_groups: completed,
          excluded_groups: excluded,
          remaining_groups: remaining,
          resumed_groups: done.size,
          matches,
          candidates_created: totals.created,
          candidates_existing: totals.existing,
          corroborated_matches: totals.corroborated,
          excluded_matches: totals.excluded,
          informational_matches: totals.informational,
          out_of_scope_matches: totals.foreign,
          unanswered_matches: totals.unanswered,
          output_malformed: malformed,
          next_stage: continued.next_stage,
          ...traffic(lane),
        };
        await recordEvidence(
          lane,
          `Template run with nuclei (${input.profiles.join(', ')}): ${lane.gate.used()} requests, ${matches} matches, ${totals.created} new candidates for review, ${completed.length} of ${groups.length} template groups covered.`,
          {
            tool: 'nuclei',
            profiles: input.profiles,
            include_mutating: input.include_mutating,
            max_requests: input.max_requests,
          },
          summary
        );
        return summary;
      } finally {
        await lane.close();
      }
    });
  };
}
