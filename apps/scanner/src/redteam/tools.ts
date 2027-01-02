// Bundled open-source tools as red-team lanes: katana for crawling (`redteam.crawl`) and nuclei
// for template and fuzzing checks (`redteam.templates`).
//
// A third-party binary sends its own requests, so it never reaches the network directly. Each run
// starts a loopback proxy that intercepts HTTPS and asks the same admission gate as the native
// checks about every single request: consent, scope, DNS pinning, the shared rate limit and the
// request budget therefore hold for the tool exactly as they do for Panoptes itself. A test
// principal's authorization is added by the proxy, and only for the origin of the workflow's
// base URL, so the tool never holds the credential and no other origin sees it.
// What a tool reports is untrusted: endpoints become surfaces that wait for review and matches
// become candidates that wait for review. A match counts only when the proxy has its request
// on record as forwarded. Nothing is filed here.

import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import { lstat, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  ACTIVE_BASELINE_SIGNAL_NOTE,
  activeBaseValue,
  activeDiscoveredSurfaces,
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
import { z } from 'zod';
import { engineEnvironment } from '../code/engine.js';
import type { JobContext, JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';
import { ADMISSION_REFUSALS, createAdmissionGate, type AdmissionGate } from './admission.js';
import {
  EGRESS_NO_REPLY_REASONS,
  EGRESS_TURNED_AWAY,
  startEgressProxy,
  type EgressProxy,
  type EgressReceipt,
} from './egress-proxy.js';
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
/** How much of the end of a tool's standard error is kept, to recognise one fixed message. */
const TOOL_STDERR_TAIL_BYTES = 2048;
const MAX_STORED_SURFACES = 500;
/**
 * A crawled path longer than this is counted and left out before the scope rules read it. It
 * is four times what a surface location may hold, so nothing that could be stored is lost.
 */
const MAX_ENDPOINT_PATH = 8_000;
const MAX_CANDIDATES = 200;
/**
 * The most that the digest of a snapshot reads. The installer allows less than half of either,
 * so only a snapshot that is not the bundled one can pass these.
 */
const MAX_SNAPSHOT_FILES = 50_000;
const MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024;
/**
 * How many distinct targets one tool run keeps on record, per outcome. The number is above the
 * largest request budget, so only refused requests can fill a record.
 */
const MAX_TRACKED_TARGETS = 30_000;
/**
 * How many connections a tool may hold to the proxy of its run. nuclei opens more than a
 * hundred while admission is slow, and a connection beyond the limit gets the proxy's own 503
 * in place of the target's answer.
 */
const TOOL_PROXY_SOCKETS = 512;
const RULES_CHANGED = 'The engagement rules changed during the run.';
const TIME_LIMIT = 'The run reached its time limit.';
const TRACKING_FULL =
  'The run refused more requests than it keeps on record. Matches without a forwarded request on record were discarded.';
const THROTTLED =
  'The rate limit, the DNS policy or the connection limit of the proxy refused requests of a template group.';
const UNREACHED = 'No request of a template group reached the target.';
/** Why a group with more matches than one run stores is not covered yet. */
const CANDIDATE_LIMIT = 'Matches of the group were left out at the candidate limit of one run.';
const UNRECORDED_REFUSAL_CAUTION =
  'The proxy refused requests of the run whose target is not on record. Verify before accepting.';
const OTHER_INPUT_CAUTION =
  'The native check proved this class on this surface for another input. Verify whether this is the same weakness.';
const UNPLACED_INPUT_CAUTION =
  'The native check proved this class on this surface, and the tool did not report the input of this match as a query parameter. Verify whether this is the same weakness.';
const UNNAMED_INPUT_CAUTION =
  'The native check proved this class on this surface, and the template names no input. Verify whether this is the same weakness.';
const UNDECIDED_CAUTION =
  'Caution: the native active check for this class on this surface could not decide and waits for a person. Verify before accepting.';
/** What nuclei writes, and ends with an error, when its filters leave no template to run. */
const NO_TEMPLATES = /no templates provided for scan/i;
/** Reasons of an exchange that the proxy ended without an answer of its own. */
const NO_REPLY: ReadonlySet<string> = new Set(EGRESS_NO_REPLY_REASONS);

/** Rolls back the row in hand: the job was interrupted while the row was written. */
class Interrupted extends Error {}

/** Spawn errors that mean the binary cannot be executed at all. */
const CANNOT_EXECUTE: ReadonlySet<string> = new Set(['ENOENT', 'EACCES', 'ENOEXEC']);
/** The interception authority of one run, written into the tool's scratch home. */
export const EGRESS_CA_FILE = 'egress-ca.pem';
/**
 * Refusals after which a tool would only spin: the run ends and its output is dropped. A used-up
 * request budget also stops the tool, but what it found inside the budget is kept.
 */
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
  /**
   * The end of what the tool wrote to standard error, bounded. It is compared with fixed texts
   * only; it is never stored, logged or returned.
   */
  readonly stderr?: string;
}

/**
 * Runs a bundled tool in its own process group with the small engine environment (no database
 * URL, no token). Unlike the scan engines, what it printed before a time limit is kept: a crawl
 * or a template run that was cut short still found what it found. Of standard error only a
 * short tail is kept. A binary that cannot be executed reads as `missing`.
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
    let errorTail: Buffer = Buffer.alloc(0);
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
      resolve({
        kind,
        ...(code === undefined ? {} : { code }),
        stdout,
        ...(errorTail.length === 0 ? {} : { stderr: errorTail.toString('utf8') }),
      });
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
    child.stderr.on('data', (chunk: Buffer) => {
      errorTail = Buffer.concat([errorTail, chunk]).subarray(-TOOL_STDERR_TAIL_BYTES);
    });
    child.on('error', (error) => {
      const code: unknown = error instanceof Error && 'code' in error ? error.code : undefined;
      finish(typeof code === 'string' && CANNOT_EXECUTE.has(code) ? 'missing' : 'killed');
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
  /** How many distinct targets one template group keeps on record; tests lower it. */
  readonly maxTrackedTargets?: number;
  /** How many connections the tool may hold to the proxy of its run; tests lower it. */
  readonly proxySockets?: number;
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

/**
 * What the proxy did with the requests of one tool run, by the digests a receipt carries. The
 * tool cannot tell the proxy's own answer from the target's, so a match counts only when its
 * request is on record as forwarded, and not when the same request was also refused: the tool
 * may have read either answer. A request is a URL, and a method with it when the match names
 * one. Each set is capped. Once one is full the record stops, and from then on a forwarded
 * request still vouches for a match, with a caution.
 */
class RequestLog {
  /** Forwarded requests: by URL, by method and URL, and by path. */
  private readonly forwardedUrls = new Set<string>();
  private readonly forwardedCalls = new Set<string>();
  private readonly forwardedPaths = new Set<string>();
  /** Requests that the proxy answered itself, the same three ways. */
  private readonly refusedUrls = new Set<string>();
  private readonly refusedCalls = new Set<string>();
  private readonly refusedPaths = new Set<string>();
  /**
   * URLs of requests that were not forwarded and whose answer the tool did not read: the tool
   * left before the proxy answered, or the lane had stopped the tool before. No match can be
   * on such an answer, so it puts no forwarded request in doubt.
   */
  private readonly unansweredUrls = new Set<string>();
  private complete = true;
  private halted = false;
  /** True once the proxy refused a request whose target it never read. */
  private unread = false;

  constructor(private readonly cap: number) {}

  private keep(set: Set<string>, key: string): void {
    set.add(key);
    if (set.size >= this.cap) this.complete = false;
  }

  record(receipt: EgressReceipt): void {
    const forwarded = receipt.outcome === 'forwarded';
    if (receipt.url_sha256 === '') {
      // Refused before the target was read, for example when every proxy socket was taken.
      // Which path that request named is not known.
      if (!forwarded && !this.halted) this.unread = true;
      return;
    }
    if (!this.complete) return;
    const call = `${receipt.method.toUpperCase()} ${receipt.url_sha256}`;
    if (forwarded) {
      this.keep(this.forwardedUrls, receipt.url_sha256);
      this.keep(this.forwardedCalls, call);
      this.keep(this.forwardedPaths, receipt.path_sha256);
    } else if (this.halted || (receipt.reason !== undefined && NO_REPLY.has(receipt.reason)))
      this.keep(this.unansweredUrls, receipt.url_sha256);
    else {
      this.keep(this.refusedUrls, receipt.url_sha256);
      this.keep(this.refusedCalls, call);
      this.keep(this.refusedPaths, receipt.path_sha256);
    }
  }

  /**
   * The lane stopped the tool, and what the tool printed after that is dropped. No match can
   * come from an answer that the proxy gives from now on.
   */
  halt(): void {
    this.halted = true;
  }

  /** True once a set reached its cap. Later requests are not on record. */
  full(): boolean {
    return !this.complete;
  }

  /**
   * Whether the request of a match reached the target.
   * - `reached`: it was forwarded and never refused, or the tool spelled its URL differently
   *   and the same holds of its path.
   * - `ambiguous`: the same request was forwarded and refused. The match may be on either
   *   answer, so it says nothing certain about the target.
   * - `refused` and `unknown`: the tool read the proxy's answer, or the request is not on
   *   record as the match names it (another method, or no such path).
   * - The two `beside` verdicts keep a match with a caution: another request to its path was
   *   refused, or the proxy refused requests whose target is not on record.
   */
  verdict(
    match: NucleiMatch
  ): 'reached' | 'beside_unrecorded_refusal' | 'ambiguous' | 'refused' | 'unknown' {
    // With a method, only that method's request counts. Without one, any request to the URL.
    const method = match.method;
    const forwardedAs = (url: string): boolean =>
      method === null ? this.forwardedUrls.has(url) : this.forwardedCalls.has(`${method} ${url}`);
    const refusedAs = (url: string): boolean =>
      method === null ? this.refusedUrls.has(url) : this.refusedCalls.has(`${method} ${url}`);
    const forwarded = match.url_sha256.filter(forwardedAs);
    if (forwarded.length > 0) {
      if (forwarded.every(refusedAs)) return 'ambiguous';
      return this.complete && !this.unread ? 'reached' : 'beside_unrecorded_refusal';
    }
    const onRecord = (url: string): boolean =>
      this.forwardedUrls.has(url) || this.refusedUrls.has(url) || this.unansweredUrls.has(url);
    if (match.url_sha256.every(onRecord))
      // Each URL is on record, and none as forwarded by the method of the match.
      return match.url_sha256.some((url) => this.forwardedUrls.has(url)) ? 'unknown' : 'refused';
    // The tool may spell a URL differently from the request it sent. The path then decides,
    // but only while the record is complete: an unrecorded refusal could be this request.
    if (!this.complete || !this.forwardedPaths.has(match.path_sha256)) return 'unknown';
    // A refused request to that path may be the one the match is on: the path does not tell
    // the two apart.
    if (this.refusedPaths.has(match.path_sha256)) return 'ambiguous';
    return this.unread ? 'beside_unrecorded_refusal' : 'reached';
  }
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
  /** Aborts when the job is cancelled or the run ends. The proxy and the gate stop with it. */
  readonly signal: AbortSignal;
  readonly home: string;
  readonly refusals: Map<string, number>;
  readonly now: () => Date;
  ended(): string | null;
  /** Ends the run as an ending refusal does: the tool stops and its output is dropped. */
  end(reason: string): void;
  /** True once the gate refused a request because the request budget is used up. */
  exhausted(): boolean;
  /** Connections the proxy turned away because every socket was taken. */
  turnedAway(): number;
  /**
   * Starts one tool run and returns the signal that stops that tool. Besides the end of the
   * run, a used-up request budget and a full `log` stop it; the lane itself stays open, so
   * what the tool found until then is kept. With a `log`, each exchange is recorded in it.
   */
  startTool(log: RequestLog | null): AbortSignal;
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
  readonly requested_by: RedteamRequester;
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
  let credentialOrigin: string | null = null;
  if (input.principal_id !== undefined) {
    principal = principalRows[0] === undefined ? null : principalRow.parse(principalRows[0]);
    if (principal === null || principal.authorization_ciphertext === null)
      throw new Error('the selected principal is missing or has no sealed authorization');
    // The authorization goes to the workflow's own origin only. The scope may select origins
    // that another party hosts, and those must never see it.
    try {
      credentialOrigin = workflow.base_url === null ? null : new URL(workflow.base_url).origin;
    } catch {
      // A malformed base URL names no origin.
    }
    if (credentialOrigin === null || credentialOrigin === 'null')
      throw new Error('a principal needs a workflow base URL');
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
  let ended: string | null = null;
  let exhausted = false;
  let turnedAway = 0;
  let tool: { readonly stop: AbortController; readonly log: RequestLog | null } | null = null;
  let rules: ((forbidden: readonly string[]) => string | null) | null = null;
  const end = (reason: string): void => {
    if (ended !== null) return;
    ended = reason;
    stop.abort();
  };
  const proxy = await startEgressProxy({
    signal,
    token: randomBytes(24).toString('base64url'),
    maxSockets: config.proxySockets ?? TOOL_PROXY_SOCKETS,
    ...(config.upstreamCa === undefined ? {} : { upstreamCa: config.upstreamCa }),
    onReceipt: (receipt) => {
      if (receipt.reason === EGRESS_TURNED_AWAY) turnedAway += 1;
      const current = tool;
      if (current === null || current.log === null) return;
      current.log.record(receipt);
      // A full record cannot vouch for later matches. The tool stops; what is on record is kept.
      if (current.log.full()) current.stop.abort();
    },
    admit: async ({ url, method }) => {
      const credentialed = authorization !== undefined && url.origin === credentialOrigin;
      const admission = await gate.admit({ url, method, credentialed });
      if (!admission.allow) {
        refusals.set(admission.reason, (refusals.get(admission.reason) ?? 0) + 1);
        if (ENDING_REFUSALS.has(admission.reason)) end(admission.reason);
        else if (admission.reason === ADMISSION_REFUSALS.budget) {
          // Every further request would get the same answer. The tool stops, the lane stays
          // open, and what the tool found inside the budget is kept. The tool is gone before
          // this refusal is answered, so no match of it can be on a refusal from here on.
          exhausted = true;
          tool?.log?.halt();
          tool?.stop.abort();
        }
        return { allow: false, reason: admission.reason };
      }
      // The rules may have changed since the tool was started with its fixed arguments.
      const veto = rules?.(admission.forbiddenClasses) ?? null;
      if (veto !== null) {
        refusals.set(veto, (refusals.get(veto) ?? 0) + 1);
        end(veto);
        return { allow: false, reason: veto };
      }
      return {
        allow: true,
        addresses: admission.addresses,
        ...(credentialed && authorization !== undefined ? { headers: { authorization } } : {}),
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
      now,
      ended: () => ended,
      end,
      exhausted: () => exhausted,
      turnedAway: () => turnedAway,
      startTool: (log) => {
        const control = new AbortController();
        tool = { stop: control, log };
        if (exhausted) control.abort();
        return AbortSignal.any([signal, control.signal]);
      },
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
  message: string,
  /** What the run counted before it gave up, when it got as far as sending requests. */
  counted: Record<string, unknown> = {}
): Promise<Error> {
  const workflowId = stage.workflowId;
  const lane = tool === 'katana' ? 'Crawl with katana' : 'Template run with nuclei';
  const summary = `${lane} could not start: ${message}.`;
  try {
    await ctx.db`
      insert into redteam_evidence
        (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
      select id, null, 'probe', ${summary}, ${ctx.db.json({ tool })},
        ${ctx.db.json({ ...counted, started: false })}, ${sha256(summary)}, now()
      from redteam_workflows where id = ${workflowId}`;
  } catch {
    // The job error below still reports the cause.
  }
  try {
    await skipStage(ctx.db, { ...stage, discovered: [], now: new Date() });
  } catch {
    // The next stage could not be queued, so the chain ends here, and the workflow says so.
    try {
      await endPipeline(ctx.db, stage, 'The stage could not start.');
    } catch {
      // The job error below still reports the cause.
    }
  }
  return new PipelineSettled(message);
}

function exitLabel(exit: ToolExit): string {
  return exit.kind === 'exited' ? `exited ${exit.code ?? 0}` : exit.kind;
}

/**
 * The label of an exit that is an error of the tool itself: a non-zero exit code, a signal
 * that was not ours, or more output than a run may print. A time limit and a stop of our own
 * are not errors of the tool.
 */
function abnormalExit(exit: ToolExit): string | null {
  if (exit.kind === 'killed' || exit.kind === 'oversize') return exit.kind;
  return exit.kind === 'exited' && (exit.code ?? 0) !== 0 ? exitLabel(exit) : null;
}

function endedEarly(label: string): string {
  return `The tool ended early (${label}).`;
}

/** The summary sentence of a run, followed by what kept it from being a clean one. */
function sentences(base: string, notes: readonly (string | null)[]): string {
  return [base, ...notes.filter((note): note is string => note !== null)].join(' ');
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
    turned_away: lane.turnedAway(),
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

/**
 * Stores what the crawler found as surfaces that wait for review: one per method, origin and
 * route, with the parameters of every sighting. Crawler output follows the target's content,
 * so an entry that is not a valid surface is counted and left out, and a row that the database
 * refuses costs that row only. A route that already waits for review gains the parameters
 * this crawl saw in addition.
 */
async function storeEndpoints(
  lane: Lane,
  endpoints: readonly ToolEndpoint[]
): Promise<{ ids: string[]; held: string[]; invalid: number }> {
  const base = lane.workflow.base_url === null ? null : new URL(lane.workflow.base_url).origin;
  const selected = endpoints.filter((entry) => lane.origins.has(entry.origin));
  // The parser keeps a path whole, and the target decides how long it is.
  const sized = selected.filter((entry) => entry.path.length <= MAX_ENDPOINT_PATH);
  const wanted = sized.filter(
    (entry) =>
      redteamScopeAllows(lane.scopes, `${entry.origin}${entry.path}`).allowed &&
      // A surface that still waits for review is completed, not skipped.
      (knownSurface(lane, entry)?.review_status ?? 'pending') === 'pending'
  );
  const { drafts, invalid } = activeDiscoveredSurfaces(wanted, base, MAX_STORED_SURFACES);
  const ids: string[] = [];
  // Surfaces an earlier run stored and that still wait for review. This crawl saw them again,
  // so they are part of what it discovered.
  const waiting: string[] = [];
  let refused = invalid + (selected.length - sized.length);
  for (const entry of drafts) {
    // An interrupted job stores nothing more.
    if (lane.signal.aborted) break;
    const draft = entry.draft;
    const route =
      entry.origin === base ? draft.location : draft.location.slice(entry.origin.length);
    const key = `redteam-active:${lane.workflow.id}:${sha256(JSON.stringify([entry.method, entry.origin, route]))}`;
    const now = lane.now();
    try {
      // One transaction per row. A job that is interrupted while the row is written stores
      // nothing of it: the signal is read after the last statement, and the row is rolled back.
      const row = await lane.db.begin('isolation level read committed', async (tx) => {
        const kept = await (async (): Promise<{ id: string; fresh: boolean } | null> => {
          const inserted = await tx<{ id: string }[]>`
            insert into redteam_surfaces
              (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
               source_path, source_line, origin, review_status, created_at, updated_at)
            values
              (${lane.workflow.id}, ${key}, 'route', ${draft.location}, ${entry.method}, 'unknown',
               ${tx.json(draft.params)}, ${['discovered', 'katana']}::text[],
               'Found by the katana crawler. Review before testing.', 'katana', null, null,
               'deterministic', 'pending', ${now}, ${now})
            on conflict (dedupe_key) do nothing
            returning id`;
          if (inserted[0] !== undefined) return { id: inserted[0].id, fresh: true };
          const [held] = await tx<{ id: string; params: unknown; review_status: string }[]>`
            select id, params, review_status from redteam_surfaces
            where dedupe_key = ${key} and workflow_id = ${lane.workflow.id}`;
          if (held === undefined || held.review_status !== 'pending') return null;
          const params = z.array(redteamSurfaceParamSchema).safeParse(held.params);
          if (!params.success) return { id: held.id, fresh: false };
          const merged = [...params.data];
          for (const param of draft.params)
            if (
              merged.length < 100 &&
              !merged.some((have) => have.in === param.in && have.name === param.name)
            )
              merged.push(param);
          if (merged.length > params.data.length)
            await tx`
              update redteam_surfaces set params = ${tx.json(merged)}, updated_at = ${now}
              where id = ${held.id} and review_status = 'pending'`;
          return { id: held.id, fresh: false };
        })();
        if (lane.signal.aborted) throw new Interrupted();
        return kept;
      });
      // Only a row that was committed is part of what the crawl discovered.
      if (row !== null) (row.fresh ? ids : waiting).push(row.id);
    } catch (error) {
      if (error instanceof Interrupted) break;
      // A row that the database refuses costs that row only.
      refused += 1;
    }
  }
  return { ids, held: waiting, invalid: refused };
}

/** The workflow's base URL as a seed for the crawler, when it is an in-scope page of the run. */
function baseSeed(lane: Lane): string | null {
  if (lane.workflow.base_url === null) return null;
  let url: URL;
  try {
    url = new URL(lane.workflow.base_url);
  } catch {
    return null;
  }
  if (url.username !== '' || url.password !== '') return null;
  url.hash = '';
  if (!lane.origins.has(url.origin)) return null;
  return redteamScopeAllows(lane.scopes, url.toString()).allowed ? url.toString() : null;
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
      // An interrupted job, or one that lost its claim, hands nothing on.
      signal: ctx.signal,
      jobId: job.id,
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
        // The base URL itself comes first. When the scope covers a path below the origin only,
        // the origin root is refused, and the base URL is the one page the crawl can start at.
        const seeds = new Set<string>();
        const start = baseSeed(lane);
        if (start !== null) seeds.add(start);
        for (const origin of lane.origins) seeds.add(`${origin}/`);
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
          signal: lane.startTool(null),
        });
        if (exit.kind === 'missing')
          throw await unavailable(ctx, stage, 'katana', 'the katana binary is not installed');
        const ended = lane.ended();
        const live = ended === null && !lane.signal.aborted;
        const failure = live ? abnormalExit(exit) : null;
        // A crawler that broke before any request reached the target found nothing. That is a
        // failed job, not a crawl without results.
        if (failure !== null && lane.proxy.stats().forwarded === 0)
          throw new Error(
            `the crawler ended with an error before it reached the target (${failure})`
          );
        // A crawler of which no request reached the target crawled nothing, whether it sent
        // none or every one was refused. That is a stage that could not run, not a target
        // without pages. The note keeps the counts, so the refusals say why.
        if (live && failure === null && lane.proxy.stats().forwarded === 0)
          throw await unavailable(
            ctx,
            stage,
            'katana',
            'no request of the crawler reached the target',
            traffic(lane)
          );
        // An ended run and an interrupted job publish nothing. A run that the request budget
        // stopped is neither, so what it found is kept.
        const parsed = parseKatanaOutput(live ? exit.stdout : '');
        const kept = live
          ? await storeEndpoints(lane, parsed.items)
          : { ids: [], held: [], invalid: 0 };
        const storedIds = kept.ids;
        const stored = storedIds.length;
        // What the crawl discovered and a person has not reviewed: new surfaces and surfaces an
        // earlier crawl left waiting. An assessment that accepts discoveries accepts both.
        const discovered = [...kept.ids, ...kept.held];
        const accepts = stage.pipeline?.accept_discovered === true;
        const early = failure === null ? null : endedEarly(failure);
        const stopped = !live
          ? null
          : lane.exhausted()
            ? ADMISSION_REFUSALS.budget
            : (early ?? (exit.kind === 'timed_out' ? TIME_LIMIT : null));
        const summary = {
          tool: 'katana',
          workflow_id: lane.workflow.id,
          exit: exitLabel(exit),
          halted: ended,
          stopped,
          abnormal_exit: failure,
          endpoints: parsed.items.length,
          output_lines: parsed.lines,
          output_malformed: parsed.malformed,
          output_truncated: parsed.truncated,
          surfaces_for_review: stored,
          surfaces_seen_again: kept.held.length,
          endpoints_not_storable: kept.invalid,
          ...traffic(lane),
        };
        await recordEvidence(
          lane,
          sentences(
            `Crawl with katana: ${lane.gate.used()} requests, ${parsed.items.length} endpoints seen, ${stored} new surfaces stored for review.`,
            [
              failure === null
                ? null
                : `The tool ended abnormally (${failure}); the result is partial.`,
              stopped === early ? null : stopped,
              // With an assessment that accepts discoveries, the chain says what it accepted.
              accepts || discovered.length === 0
                ? null
                : `${discovered.length} discovered surfaces still wait for review.`,
            ]
          ),
          {
            tool: 'katana',
            depth: input.depth,
            max_requests: input.max_requests,
            seeds: seeds.size,
          },
          summary
        );
        // The chain moves last. If anything above fails, no next stage is queued, and the note
        // that the chain ended is true.
        const continued = live
          ? await continuePipeline(lane.db, { ...stage, discovered, now: lane.now() })
          : await endPipeline(lane.db, stage, ended ?? ADMISSION_REFUSALS.cancelled);
        return {
          ...summary,
          accepted_surfaces: continued.accepted_surfaces,
          surfaces_still_pending: discovered.length - continued.accepted_surfaces,
          next_stage: continued.next_stage,
        };
      } finally {
        await lane.close();
      }
    });
  };
}

/**
 * The class of the native catalog that a template's tags name, if any. The tags of `exposure`
 * are too broad to say that a native check tested the same thing, so it is asked for apart.
 */
function nativeClass(match: NucleiMatch): RedteamActiveClass | null {
  for (const checkClass of REDTEAM_ACTIVE_CLASSES) {
    if (checkClass === 'exposure') continue;
    const tags = REDTEAM_TEMPLATE_CLASS_TAGS[checkClass] ?? [];
    if (tags.some((tag) => match.tags.includes(tag))) return checkClass;
  }
  return null;
}

function namesExposure(match: NucleiMatch): boolean {
  return REDTEAM_TEMPLATE_CLASS_TAGS.exposure.some((tag) => match.tags.includes(tag));
}

/**
 * Whether the title of a native candidate names the given query parameter. Such a title ends
 * with the place and the name of the input it proved, as `activeFinding` writes it. A proof
 * for an input of that name in another place, a path parameter for example, is another input.
 */
function namesQueryParameter(title: string, name: string): boolean {
  return title.endsWith(`(query parameter ${name})`);
}

/**
 * Whether a template proves its class by the signal that a page can show without any payload:
 * database error text for an error-based SQL injection template, which nuclei tags `error`,
 * and the content of a system file for a file inclusion template. A template that times an
 * answer or compares two answers relies on something else.
 */
function readsPageSignal(match: NucleiMatch, checkClass: RedteamActiveClass): boolean {
  if (checkClass === 'sqli') return match.tags.includes('error');
  if (checkClass === 'path-traversal') return match.tags.includes('lfi');
  return false;
}

/** A tool-reported name as printable ASCII of a bounded length. */
function printable(value: string, max: number): string {
  return value
    .replace(/[^\x20-\x7e]/gu, (char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16)}}`)
    .slice(0, max);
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
  cautions: readonly string[]
): {
  title: string;
  severity: NucleiMatch['severity'];
  reproduction: string;
  impact: string;
  remediation: string;
} {
  const where = `${match.origin}${match.path}`;
  const parameter = match.parameter === null ? null : printable(match.parameter, 100);
  const lines = [
    `Nuclei template ${match.template_id} (${match.severity}) matched at ${where}.`,
    match.matcher === null ? null : `Matcher: ${match.matcher}.`,
    parameter === null ? null : `Fuzzed parameter: ${parameter}.`,
    match.position === null ? null : `Fuzzed part of the request: ${match.position}.`,
    match.tags.length === 0 ? null : `Template tags: ${match.tags.join(', ')}.`,
    `Template group: ${label}. Run the same template against this URL to reproduce.`,
    ...cautions,
    'A template match is evidence to verify, not a confirmed weakness. Raw requests and responses were not stored.',
  ].filter((line): line is string => line !== null);
  // The parameter is part of the title: two parameters of one path are two candidates. It
  // comes last, so the rest is cut to make room for it.
  const suffix = parameter === null ? '' : ` (parameter ${parameter})`;
  return {
    title: `${`${match.name} at ${where}`.slice(0, 500 - suffix.length)}${suffix}`,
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
  overLimit: number;
  informational: number;
  foreign: number;
  unanswered: number;
  /** Matches on a request that was forwarded once and refused once. */
  ambiguous: number;
  corroborated: number;
  excluded: number;
  /** Matches on a page of which the native check found that it shows the signal anyway. */
  baseline: number;
}

async function storeMatches(
  lane: Lane,
  log: RequestLog,
  matches: readonly NucleiMatch[],
  label: string,
  totals: Stored,
  forbiddenTags: readonly string[],
  /** Whether the matches come from the fuzzing profile, which changes query parameters. */
  fuzzing: boolean
): Promise<void> {
  for (const match of matches) {
    // An interrupted job stores nothing more.
    if (lane.signal.aborted) return;
    // The tool cannot tell the proxy's refusal from the target's answer. A match is stored only
    // when its request is on record as forwarded; any other match says nothing about the target.
    const verdict = log.verdict(match);
    if (verdict === 'refused') {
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
    if (verdict === 'unknown') {
      totals.unanswered += 1;
      continue;
    }
    // The same request was forwarded once and refused once, and the tool may have read either
    // answer. Such a match says nothing certain about the target.
    if (verdict === 'ambiguous') {
      totals.ambiguous += 1;
      continue;
    }
    // A template that a forbidden class names is not reported, even if its own tags got it run.
    if (forbiddenTags.some((tag) => match.tags.includes(tag))) {
      totals.excluded += 1;
      continue;
    }
    const surface = knownSurface(lane, { method: 'GET', origin: match.origin, path: match.path });
    const checkClass = nativeClass(match);
    const classes: string[] = [
      ...(checkClass === null ? [] : [checkClass]),
      ...(namesExposure(match) ? ['exposure'] : []),
    ];
    const cautions: string[] = [];
    if (surface !== undefined && classes.length > 0) {
      const native = await lane.db<
        { check_class: string; status: string; note: string | null; proven: string[] }[]
      >`
        select c.check_class, c.status, c.note, array(
          select f.title from redteam_findings f
          where f.check_id = c.id and f.review_status in ('pending', 'accepted')
        ) as proven
        from redteam_checks c
        where c.surface_id = ${surface.id} and c.check_class = any(${classes}::text[])`;
      const proven = native.flatMap((check) => check.proven);
      // The native catalog already proved this class for this very input, with its own
      // reproduction. A second, weaker candidate for the same weakness would only add review
      // work. A proof for another input of the surface is not a proof of this match, and the
      // same name in another place is another input. So the match counts as proven only when
      // the tool says that its input is in the query and the native proof names that query
      // parameter. nuclei names the place of every fuzzing match. It leaves the name out when
      // a template changed all parameters of that place at once; on a surface with one query
      // parameter that is this parameter.
      const queried = surface.params.filter((param) => param.in === 'query');
      const input =
        match.position !== 'query'
          ? null
          : (match.parameter ?? (fuzzing && queried.length === 1 ? queried[0]!.name : null));
      if (input !== null && proven.some((title) => namesQueryParameter(title, input))) {
        totals.corroborated += 1;
        continue;
      }
      const undecided = native.filter(
        (check) =>
          check.check_class === checkClass &&
          check.status === 'todo' &&
          (check.note ?? '').startsWith('Active check needs review.')
      );
      // The native check found that this page shows the signal of the class without any
      // payload, and left the class open for a person for that reason. Its note says so, and
      // the note is the word of the run that produced the check's current state. A template
      // that proves its class by that same signal reads no baseline, so its match on this
      // page is that signal and no evidence of its own. A template that relies on another
      // signal, a delay for example, is stored with the caution below.
      if (
        checkClass !== null &&
        readsPageSignal(match, checkClass) &&
        undecided.some((check) => (check.note ?? '').includes(ACTIVE_BASELINE_SIGNAL_NOTE))
      ) {
        totals.baseline += 1;
        continue;
      }
      if (proven.length > 0)
        cautions.push(
          match.parameter === null
            ? UNNAMED_INPUT_CAUTION
            : match.position === 'query'
              ? OTHER_INPUT_CAUTION
              : UNPLACED_INPUT_CAUTION
        );
      if (
        native.some(
          (check) =>
            check.check_class === checkClass &&
            check.status === 'pass' &&
            (check.note ?? '').startsWith('Resisted')
        )
      )
        cautions.push(
          'Caution: the native active check for this class on this surface resisted, with a baseline control. Verify before accepting.'
        );
      // The native check ran and left the class open, for example because the page shows the
      // same signal without any payload. A template reads no baseline, so its match may be
      // that signal.
      else if (undecided.length > 0) cautions.push(UNDECIDED_CAUTION);
    }
    if (verdict === 'beside_unrecorded_refusal') cautions.push(UNRECORDED_REFUSAL_CAUTION);
    // The native catalog proves an exposed sensitive file by its content: in the sweep of
    // well-known paths, or with the ledger check of the path when a surface maps it. A template
    // that matches the same path describes the same file under another name.
    const base = lane.workflow.base_url === null ? null : new URL(lane.workflow.base_url).origin;
    const sweptAs = [` at GET ${match.origin}${match.path}`];
    if (match.origin === base) sweptAs.push(` at GET ${match.path}`);
    const [swept] = await lane.db<{ proven: boolean }[]>`
      select exists (
        select 1 from redteam_findings
        where workflow_id = ${lane.workflow.id}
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
    const candidate = candidateFor(match, label, cautions);
    let saved: 'created' | 'existing' | 'over_limit';
    try {
      saved = await lane.db.begin('isolation level read committed', async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended(${`redteam-active:${lane.workflow.id}`}, 0))`;
        const [prior] = await tx<{ id: string }[]>`
          select id from redteam_findings
          where workflow_id = ${lane.workflow.id} and check_id is null and title = ${candidate.title}
            and review_status <> 'superseded' limit 1`;
        if (prior !== undefined) return 'existing' as const;
        // One run stores a bounded number of candidates. What is left out is counted, not lost
        // silently: the next run reports it again.
        if (totals.created >= MAX_CANDIDATES) return 'over_limit' as const;
        const now = lane.now();
        await tx`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, finding_id, agent_run_id, rechecked, review_status, created_at, updated_at)
          values
            (${lane.workflow.id}, null, ${surface?.id ?? null}, ${candidate.title},
             ${candidate.severity}, 'likely', ${candidate.reproduction}, ${candidate.impact},
             ${candidate.remediation}, null, null, false, 'pending', ${now}, ${now})`;
        // A job that was interrupted while the candidate was written stores nothing of it.
        if (lane.signal.aborted) throw new Interrupted();
        return 'created' as const;
      });
    } catch (error) {
      if (error instanceof Interrupted) return;
      throw error;
    }
    if (saved === 'created') totals.created += 1;
    else if (saved === 'existing') totals.existing += 1;
    else totals.overLimit += 1;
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

/**
 * The identity of the installed snapshot that a run uses, by content: a digest of every file
 * in the selected profile directories, of the helper files that templates read and of the
 * ignore file, each with its path and its bytes. An edit of one template in place changes it.
 * The root's own entries are left out, because nuclei may write an index of its own there.
 * Null when the content cannot be read as plain files within the bounds. Such a run neither
 * continues an earlier one nor is continued.
 */
async function snapshotIdentity(
  root: string,
  profileDirectories: readonly string[]
): Promise<string | null> {
  const hash = createHash('sha256');
  let files = 0;
  let bytes = 0;
  const file = async (relative: string): Promise<void> => {
    const data = await readFile(path.join(root, relative));
    files += 1;
    bytes += data.length;
    if (files > MAX_SNAPSHOT_FILES || bytes > MAX_SNAPSHOT_BYTES)
      throw new Error('the snapshot is larger than a digest reads');
    hash.update(`${relative}\0${data.length}\0`);
    hash.update(data);
  };
  const directory = async (relative: string, depth: number): Promise<void> => {
    if (depth > 32) throw new Error('the snapshot is deeper than a digest reads');
    const entries = await readdir(path.join(root, relative), { withFileTypes: true });
    // By code unit, so that the order does not depend on a locale.
    entries.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
    for (const entry of entries) {
      const child = `${relative}/${entry.name}`;
      if (entry.isDirectory()) await directory(child, depth + 1);
      else if (entry.isFile()) await file(child);
      // A link or another kind of entry is not content that this digest can vouch for.
      else throw new Error('the snapshot holds an entry that is not a plain file');
    }
  };
  /** Reads a part that a snapshot may lack. A part of another kind than expected is an error. */
  const optional = async (relative: string, kind: 'file' | 'directory'): Promise<void> => {
    const found = await lstat(path.join(root, relative)).catch((error: unknown) => {
      if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return null;
      throw error;
    });
    if (found === null) return;
    if (kind === 'file' && found.isFile()) await file(relative);
    else if (kind === 'directory' && found.isDirectory()) await directory(relative, 0);
    else throw new Error('the snapshot holds an entry that is not a plain file');
  };
  try {
    for (const relative of [...new Set(profileDirectories)].sort()) await directory(relative, 0);
    await optional('helpers', 'directory');
    await optional('.nuclei-ignore', 'file');
  } catch {
    return null;
  }
  return hash.digest('hex');
}

/**
 * What a run was allowed to do and what it ran against, as one value. A later run continues an
 * unfinished one only when this is the same. Other profiles, write methods, other forbidden
 * methods, another principal or another authorization of the same one, other scope rules,
 * other forbidden tags, another snapshot, and other origins or fuzzing targets each make the
 * earlier coverage a different one. A group counts as covered although a forbidden method of
 * its templates was refused, so a method that is permitted later must start it again.
 */
function resumeKey(
  lane: Lane,
  input: { readonly profiles: readonly string[]; readonly include_mutating: boolean },
  templatesRoot: string,
  forbiddenTags: readonly string[],
  snapshot: string,
  fuzzTargets: readonly string[]
): string {
  return sha256(
    JSON.stringify([
      [...input.profiles].sort(),
      input.include_mutating,
      [...new Set(lane.workflow.forbidden_methods)].sort(),
      lane.principal?.id ?? null,
      lane.principal?.authorization_fingerprint ?? null,
      [...forbiddenTags].sort(),
      templatesRoot,
      snapshot,
      sha256(
        JSON.stringify(
          lane.scopes.map((rule) => JSON.stringify([rule.pattern, rule.exclude])).sort()
        )
      ),
      sha256(JSON.stringify([[...lane.origins].sort(), [...fuzzTargets].sort()])),
    ])
  );
}

interface Progress {
  /** Groups an earlier, unfinished run with the same key covered. */
  readonly completed: Set<string>;
  /** Groups that did not fit the limits of an earlier run. */
  readonly unfit: Set<string>;
}

/**
 * The progress of the newest run with the same resume key, if that run left groups over. Only
 * a row with that key counts: a note that the tool could not start carries none.
 */
async function priorProgress(lane: Lane, key: string): Promise<Progress> {
  const rows = await lane.db<{ response_meta: unknown }[]>`
    select response_meta from redteam_evidence
    where workflow_id = ${lane.workflow.id} and check_id is null
      and request_meta ->> 'tool' = 'nuclei'
      and response_meta ->> 'resume_key' = ${key}
    order by created_at desc, id desc limit 1`;
  const none: Progress = { completed: new Set(), unfit: new Set() };
  const meta = rows[0]?.response_meta;
  if (typeof meta !== 'object' || meta === null) return none;
  const progress = meta as {
    completed_groups?: unknown;
    unfit_groups?: unknown;
    remaining_groups?: unknown;
  };
  if (progress.remaining_groups === 0 || !Array.isArray(progress.completed_groups)) return none;
  const names = (value: unknown): Set<string> =>
    new Set(
      Array.isArray(value)
        ? value.filter((group): group is string => typeof group === 'string')
        : []
    );
  return { completed: names(progress.completed_groups), unfit: names(progress.unfit_groups) };
}

/**
 * Requests of the run that were refused so far although the rules allowed them: by the rate
 * limit, by the DNS policy, or because every socket of the proxy was taken.
 */
function throttled(lane: Lane): number {
  return (
    (lane.refusals.get(ADMISSION_REFUSALS.rate) ?? 0) +
    (lane.refusals.get(ADMISSION_REFUSALS.dns) ?? 0) +
    lane.turnedAway()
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
      // An interrupted job, or one that lost its claim, hands nothing on.
      signal: ctx.signal,
      jobId: job.id,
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
        const origins = [...lane.origins];
        const fuzzTargets = input.profiles.includes('dast') ? surfaceUrls(lane, true) : [];
        // A profile too large for one time-boxed job continues where the last run stopped, but
        // only a run that was allowed the same things and ran against the same targets with
        // the same snapshot. Without an identity of the snapshot there is no such run: this
        // one starts from the beginning and leaves no key that a later run could match.
        const startTags = redteamForbiddenTemplateTags(lane.workflow.forbidden_classes);
        const snapshot = await snapshotIdentity(
          root,
          input.profiles.map((profile) => TEMPLATE_PROFILE_DIRECTORIES[profile])
        );
        const key =
          snapshot === null ? null : resumeKey(lane, input, root, startTags, snapshot, fuzzTargets);
        const prior: Progress =
          key === null
            ? { completed: new Set(), unfit: new Set() }
            : await priorProgress(lane, key);
        const named = new Set(groups.map((entry) => entry.directory));
        const done = new Set([...prior.completed].filter((group) => named.has(group)));
        const completed = [...done];
        const unfit = new Set([...prior.unfit].filter((group) => named.has(group)));
        // A group that did not fit an earlier run goes last, so that it cannot keep the other
        // groups from running again and again.
        const order = [
          ...groups.filter((entry) => !unfit.has(entry.directory)),
          ...groups.filter((entry) => unfit.has(entry.directory)),
        ];
        const originsFile = path.join(lane.home, 'origins.txt');
        const fuzzFile = path.join(lane.home, 'fuzz.txt');
        await writeFile(originsFile, `${origins.join('\n')}\n`, { mode: 0o600 });
        await writeFile(fuzzFile, `${fuzzTargets.join('\n')}\n`, { mode: 0o600 });
        const totals: Stored = {
          created: 0,
          existing: 0,
          overLimit: 0,
          informational: 0,
          foreign: 0,
          unanswered: 0,
          ambiguous: 0,
          corroborated: 0,
          baseline: 0,
          excluded: 0,
        };
        const exits: string[] = [];
        const excluded: string[] = [];
        const skipped: string[] = [];
        const abnormal: string[] = [];
        const broke = new Set<string>();
        /** Each group that ran and is not covered, with the reason. */
        const incomplete: string[] = [];
        const reasons = new Set<string>();
        const uncovered = (directory: string, reason: string): void => {
          incomplete.push(`${directory}: ${reason}`);
          reasons.add(reason);
        };
        let firstFailure: string | null = null;
        /** The limit of the run that ended it, when one did. */
        let limit: string | null = null;
        /** The group that did not fit the limits of one run, when this run met one. */
        let oversized: string | null = null;
        let matches = 0;
        let malformed = 0;
        let truncated = false;
        const totalMs = config.templatesTimeoutMs ?? TEMPLATES_TIMEOUT_MS;
        const stopAt = performance.now() + totalMs;
        for (const group of order) {
          if (done.has(group.directory)) continue;
          if (lane.ended() !== null || lane.signal.aborted) break;
          const remainingMs = stopAt - performance.now();
          if (remainingMs < 15_000) {
            limit = TIME_LIMIT;
            break;
          }
          if (lane.exhausted() || lane.gate.remaining() === 0) {
            limit = ADMISSION_REFUSALS.budget;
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
          // The tool gets its exclusions once, as arguments, and the progress of the run is
          // recorded under the rules it started with. Any other set of rules ends the run.
          const changed = (now: readonly string[]): boolean =>
            (profileClass !== null && now.includes(profileClass)) ||
            redteamUnenforceableTemplateClasses(now).length > 0 ||
            redteamForbiddenTemplateTags(now).join(',') !== startTags.join(',');
          if (changed(forbidden)) {
            lane.end(RULES_CHANGED);
            break;
          }
          const dast = group.profile === 'dast';
          if (dast && fuzzTargets.length === 0) {
            // Nothing to fuzz yet. The group is neither covered nor failed: the next run tries
            // it again, and by then a parameter may be mapped.
            exits.push(`${group.directory}: no parameterised target`);
            skipped.push(group.directory);
            continue;
          }
          // If the rules change while the tool runs, its next request ends the run; nothing it
          // found under the old rules is stored.
          lane.watchRules((now) => (changed(now) ? RULES_CHANGED : null));
          const before = lane.proxy.stats();
          const throttledBefore = throttled(lane);
          const usedBefore = lane.gate.used();
          const log = new RequestLog(config.maxTrackedTargets ?? MAX_TRACKED_TARGETS);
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
              forbiddenTags: startTags,
            }),
            cwd: lane.home,
            home: lane.home,
            timeoutMs: remainingMs,
            signal: lane.startTool(log),
          });
          lane.watchRules(null);
          if (exit.kind === 'missing') throw await fail('the nuclei binary is not installed');
          const after = lane.proxy.stats();
          const forwarded = after.forwarded - before.forwarded;
          const attempts =
            forwarded + (after.refused - before.refused) + (after.failed - before.failed);
          const failure = abnormalExit(exit);
          // A tool that sent nothing had nothing to run: nuclei ends cleanly without a target
          // it can use, and with an error when its filters leave no template of a directory.
          const idle =
            attempts === 0 &&
            (failure === null ? exit.kind === 'exited' : NO_TEMPLATES.test(exit.stderr ?? ''));
          exits.push(
            `${group.directory}: ${idle && failure !== null ? 'no template to run' : exitLabel(exit)}`
          );
          if (lane.ended() !== null) break;
          // Read the rules once more before anything is stored. A change found here has the
          // same effect as one that a request of the tool finds.
          const current = await forbiddenClasses(lane);
          if (current === null || changed(current)) {
            lane.end(RULES_CHANGED);
            break;
          }
          // An interrupted job publishes nothing of the group it was running. A stop at the
          // request budget is not an interruption: what the tool found inside it is stored.
          if (lane.signal.aborted) break;
          const parsed = parseNucleiActiveOutput(exit.stdout);
          malformed += parsed.malformed;
          matches += parsed.items.length;
          truncated ||= parsed.truncated;
          const overBefore = totals.overLimit;
          await storeMatches(
            lane,
            log,
            parsed.items,
            group.directory,
            totals,
            startTags,
            group.profile === 'dast'
          );
          if (lane.signal.aborted) break;
          // A group counts as covered only when the tool ran it to the end, without an error,
          // inside the limits of the run, and its requests reached the target.
          limit = lane.exhausted()
            ? ADMISSION_REFUSALS.budget
            : exit.kind === 'timed_out'
              ? TIME_LIMIT
              : null;
          if (limit !== null) {
            uncovered(group.directory, limit);
            // A group that had the whole budget, or nearly the whole time, of the run to itself
            // cannot finish in any run with these limits.
            const whole = limit === TIME_LIMIT ? remainingMs >= totalMs * 0.9 : usedBefore === 0;
            if (whole) unfit.add(group.directory);
            if (unfit.has(group.directory)) oversized = group.directory;
            break;
          }
          // After a group that is not covered, the next one still runs while budget and time
          // remain, so that one failing group does not keep the others from being covered.
          if (log.full()) uncovered(group.directory, TRACKING_FULL);
          else if (idle) skipped.push(group.directory);
          else if (failure !== null) {
            abnormal.push(`${group.directory}: ${failure}`);
            firstFailure ??= failure;
            broke.add(endedEarly(failure));
            uncovered(group.directory, endedEarly(failure));
          } else if (exit.kind !== 'exited')
            uncovered(group.directory, endedEarly(exitLabel(exit)));
          else if (throttled(lane) > throttledBefore) uncovered(group.directory, THROTTLED);
          else if (forwarded === 0) uncovered(group.directory, UNREACHED);
          // Matches of this group were left out at the limit of one run. The group runs again
          // next time, so that they are reported then.
          else if (totals.overLimit > overBefore) uncovered(group.directory, CANDIDATE_LIMIT);
          else {
            completed.push(group.directory);
            unfit.delete(group.directory);
          }
        }
        const halted = lane.ended();
        const live = halted === null && !lane.signal.aborted;
        // One reason stands for the run: the limit that ended it, else a full record, else the
        // first error of the tool, else the first other reason a group was not covered. The
        // evidence sentence names every reason.
        const stopped =
          limit ??
          (reasons.has(TRACKING_FULL)
            ? TRACKING_FULL
            : firstFailure !== null
              ? endedEarly(firstFailure)
              : ([...reasons][0] ?? null));
        // A tool that broke before any request of the run reached the target tested nothing.
        // That is a failed job, not a run without matches.
        if (live && firstFailure !== null && lane.proxy.stats().forwarded === 0)
          throw new Error(
            `the template tool ended with an error before it reached the target (${firstFailure})`
          );
        const remaining = groups.filter(
          (entry) =>
            !completed.includes(entry.directory) &&
            !excluded.includes(entry.directory) &&
            !skipped.includes(entry.directory)
        ).length;
        const limitNote =
          oversized === null
            ? null
            : `The template group ${oversized} did not fit the limits of one run. Raise max_requests or the workflow request rate.`;
        const summary = {
          tool: 'nuclei',
          workflow_id: lane.workflow.id,
          profiles: input.profiles,
          exits,
          halted,
          stopped,
          limit_note: limitNote,
          abnormal_exits: abnormal,
          incomplete_groups: incomplete,
          completed_groups: completed,
          excluded_groups: excluded,
          skipped_groups: skipped,
          unfit_groups: [...unfit],
          remaining_groups: remaining,
          resumed_groups: done.size,
          resume_key: key,
          matches,
          candidates_created: totals.created,
          candidates_existing: totals.existing,
          candidates_over_limit: totals.overLimit,
          corroborated_matches: totals.corroborated,
          baseline_signal_matches: totals.baseline,
          excluded_matches: totals.excluded,
          informational_matches: totals.informational,
          out_of_scope_matches: totals.foreign,
          unanswered_matches: totals.unanswered,
          ambiguous_matches: totals.ambiguous,
          output_malformed: malformed,
          output_truncated: truncated,
          ...traffic(lane),
        };
        await recordEvidence(
          lane,
          sentences(
            `Template run with nuclei (${input.profiles.join(', ')}): ${lane.gate.used()} requests, ${matches} matches, ${totals.created} new candidates for review, ${completed.length} of ${groups.length} template groups covered.`,
            [
              abnormal.length === 0
                ? null
                : `The tool ended abnormally (${abnormal.slice(0, 3).join('; ')}).`,
              // An abnormal exit is named above, with its group.
              // The candidate limit is named below, with its number.
              ...[...reasons, ...(limit === null ? [] : [limit])].filter(
                (reason, index, all) =>
                  reason !== CANDIDATE_LIMIT && !broke.has(reason) && all.indexOf(reason) === index
              ),
              limitNote,
              totals.overLimit === 0
                ? null
                : `${totals.overLimit} more matches were left out at the limit of ${MAX_CANDIDATES} new candidates for one run. Their groups are not covered and run again next time.`,
              truncated ? 'The tool reported more matches than one template group may.' : null,
              totals.baseline === 0
                ? null
                : `${totals.baseline} matches were not stored: the native check found that the page shows the same signal without any payload, and keeps that check open for review.`,
            ]
          ),
          {
            tool: 'nuclei',
            profiles: input.profiles,
            include_mutating: input.include_mutating,
            max_requests: input.max_requests,
          },
          summary
        );
        // The chain moves last. If anything above fails, no next stage is queued, and the note
        // that the chain ended is true.
        const continued = live
          ? await continuePipeline(lane.db, { ...stage, discovered: [], now: lane.now() })
          : await endPipeline(lane.db, stage, halted ?? ADMISSION_REFUSALS.cancelled);
        return { ...summary, next_stage: continued.next_stage };
      } finally {
        await lane.close();
      }
    });
  };
}
