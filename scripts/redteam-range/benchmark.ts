// Measures the active check engine against the Northwind Ledger range.
//
// The real scanner handler runs against a real database and the real range over loopback. The
// range's ground truth scores every case: a planted weakness that is proven is a true positive,
// a decoy or a fixed endpoint that is reported is a false positive. Undecided results are counted
// on their own and never as a pass.

import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { planRedteamWorkflow } from '@panoptes/capabilities';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { sealOpaqueSecret } from '@panoptes/models';
import { redteamActive } from '../../apps/scanner/src/redteam/active.js';
import { createEgressAuthority } from '../../apps/scanner/src/redteam/egress-cert.js';
import {
  RANGE_TEST_TIMING,
  startRange,
  type Range,
  type RangeCase,
  type RangeMode,
} from './range.js';

/** Cases that only a template lane could find. The native catalog now covers every case. */
const TEMPLATE_CASES: ReadonlySet<string> = new Set<string>();

export type BenchmarkLane = 'native' | 'templates';

export interface BenchmarkCase {
  readonly id: string;
  readonly kind: RangeCase['kind'];
  readonly lane: BenchmarkLane;
  readonly check_class: string;
  readonly expected: 'vulnerable' | 'resisted';
  readonly verdict: string;
  readonly technique: string | null;
  readonly outcome: 'tp' | 'fp' | 'fn' | 'tn' | 'undecided';
}

export interface BenchmarkScore {
  readonly mode: RangeMode;
  readonly cases: readonly BenchmarkCase[];
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly tn: number;
  readonly undecided: number;
  /** Candidates raised for something the ground truth does not list at all. */
  readonly unexpected_candidates: readonly string[];
  readonly precision: number | null;
  readonly recall: number | null;
  /** Candidate rows that wait for review after the runs, whatever check they belong to. */
  readonly candidates: number;
  readonly requests: number;
  readonly canary_hits: number;
  readonly posts: number;
  readonly non_get_requests_without_opt_in: number;
}

interface Summary {
  readonly requests: number;
  readonly halted: string | null;
  readonly results: readonly {
    check_id: string;
    surface_id: string;
    check_class: string;
    verdict: string;
    technique: string | null;
  }[];
}

/** The administrator who answers for the runs of each seeded workflow. */
const requesters = new Map<string, string>();
const UNKNOWN_REQUESTER = '00000000-0000-4000-8000-00000000a11d';

async function requesterFor(owner: Sql, workflowId: string): Promise<void> {
  const [row] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
  requesters.set(workflowId, row!.id);
}

function job(workflowId: string, input: Record<string, unknown>): Job {
  const requested_by = { account_id: requesters.get(workflowId) ?? UNKNOWN_REQUESTER };
  return {
    payload: {
      text: JSON.stringify({ workflow_id: workflowId, acknowledged: true, requested_by, ...input }),
    },
  } as unknown as Job;
}

async function seedWorkflow(
  owner: Sql,
  range: Range,
  cases: readonly RangeCase[]
): Promise<{ workflowId: string; surfaces: Map<string, string> }> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Northwind Ledger range', 'Example', 'gray_box', 'Synthetic loopback range')
    returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Range benchmark', 'internal', 'local', ${range.origin}, 100, true,
       'offensive', false)
    returning id`;
  const workflowId = workflow!.id;
  for (const scope of [
    { pattern: `${range.origin}/*`, exclude: false },
    { pattern: range.origin, exclude: false },
    { pattern: `${range.origin}/admin/*`, exclude: true },
  ])
    await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
      values (${workflowId}, ${scope.pattern}, ${scope.exclude})`;
  const surfaces = new Map<string, string>();
  for (const entry of cases) {
    const [row] = await owner<{ id: string }[]>`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, source)
      values
        (${workflowId}, ${`range-${randomUUID()}`}, 'route', ${entry.path}, ${entry.method},
         ${entry.reach}, ${owner.json(entry.params.map((param) => ({ ...param })))}, 'range')
      returning id`;
    surfaces.set(entry.id, row!.id);
  }
  await planRedteamWorkflow(owner, workflowId);
  await requesterFor(owner, workflowId);
  return { workflowId, surfaces };
}

function scoreCases(
  range: Range,
  cases: readonly RangeCase[],
  surfaces: ReadonlyMap<string, string>,
  results: Summary['results']
): { scored: BenchmarkCase[]; unexpected: string[] } {
  const scored: BenchmarkCase[] = [];
  const claimed = new Set<string>();
  for (const entry of cases) {
    const surfaceId = surfaces.get(entry.id);
    // A check can be run more than once (without and with write methods). The case is scored
    // by the worst thing any run said about it: one report of a weakness counts.
    const matching = results.filter(
      (candidate) =>
        candidate.surface_id === surfaceId && candidate.check_class === entry.check_class
    );
    const result =
      matching.find((candidate) => candidate.verdict === 'vulnerable') ??
      matching.find((candidate) => candidate.verdict !== 'not_run') ??
      matching[0];
    if (result !== undefined) claimed.add(`${result.surface_id} ${result.check_class}`);
    const expected = range.expected(entry.id);
    const verdict = result?.verdict ?? 'not_run';
    const outcome: BenchmarkCase['outcome'] =
      verdict === 'vulnerable'
        ? expected === 'vulnerable'
          ? 'tp'
          : 'fp'
        : expected === 'vulnerable'
          ? 'fn'
          : verdict === 'resisted'
            ? 'tn'
            : 'undecided';
    scored.push({
      id: entry.id,
      kind: entry.kind,
      lane: TEMPLATE_CASES.has(entry.id) ? 'templates' : 'native',
      check_class: entry.check_class,
      expected,
      verdict,
      technique: result?.technique ?? null,
      outcome,
    });
  }
  const unexpected = results
    .filter(
      (result) =>
        result.verdict === 'vulnerable' &&
        !claimed.has(`${result.surface_id} ${result.check_class}`)
    )
    .map((result) => {
      const owner = [...surfaces.entries()].find(([, id]) => id === result.surface_id)?.[0];
      return `${owner ?? result.surface_id} ${result.check_class}`;
    });
  return { scored, unexpected };
}

/**
 * Runs the engine over the whole range in one mode. Anonymous GET checks run first, then write
 * methods with the opt-in, then the authenticated surface over HTTPS with a sealed principal.
 */
export async function runRangeBenchmark(mode: RangeMode): Promise<BenchmarkScore> {
  const directory = await mkdtemp(join(tmpdir(), 'redteam-range-key-'));
  const key = Buffer.alloc(32, 11);
  const keyFile = join(directory, 'host-key');
  await writeFile(keyFile, key, { mode: 0o400 });
  const env = { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: keyFile };
  const authority = createEgressAuthority();
  const leaf = authority.issue('localhost');
  const { delays: timingDelays, holdMs } = RANGE_TEST_TIMING;
  const range = await startRange({ mode, holdMs });
  const secure = await startRange({
    mode,
    holdMs,
    tls: { key: leaf.keyPem, cert: leaf.certPem },
  });
  try {
    return await withScannerTestDb(async (scanner, owner) => {
      const context = {
        db: scanner,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      };
      const open = range.cases.filter((entry) => entry.reach === 'anyone');
      const { workflowId, surfaces } = await seedWorkflow(owner, range, open);
      const handler = redteamActive({ env, timingDelays });
      const anonymous = (await handler(
        job(workflowId, { max_requests: 2000 }),
        context
      )) as Summary;
      const nonGet = range.requests().filter((entry) => entry.method !== 'GET').length;
      const writes = (await handler(
        job(workflowId, { max_requests: 2000, include_mutating: true }),
        context
      )) as Summary;
      // The authenticated surface is reached only over HTTPS and only with a sealed principal.
      const secureOrigin = `https://localhost:${secure.port}`;
      const secureRange: Range = { ...secure, origin: secureOrigin };
      const privateCases = secure.cases.filter((entry) => entry.reach === 'user');
      const authenticated = await seedWorkflow(owner, secureRange, privateCases);
      await owner`delete from redteam_scope_rules where workflow_id = ${authenticated.workflowId}`;
      await owner`insert into redteam_scope_rules (workflow_id, pattern)
        values (${authenticated.workflowId}, ${`localhost:${secure.port}`})`;
      const principal = secure.principals[0]!;
      const sealed = sealOpaqueSecret(
        `redteam-principal:${authenticated.workflowId}:${principal.name}`,
        principal.authorization,
        key
      );
      const [principalRow] = await owner<{ id: string }[]>`
        insert into redteam_principals
          (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
           authorization_auth_tag, authorization_masked, authorization_fingerprint)
        values
          (${authenticated.workflowId}, ${principal.name}, ${principal.role}, ${principal.tenant},
           ${sealed.iv}, ${sealed.ciphertext}, ${sealed.authTag}, 'Configured',
           ${sealed.secretFingerprint})
        returning id`;
      const signedIn = (await redteamActive({ env, ca: authority.certPem, timingDelays })(
        job(authenticated.workflowId, { max_requests: 2000, principal_id: principalRow!.id }),
        context
      )) as Summary;
      const first = scoreCases(range, open, surfaces, [...anonymous.results, ...writes.results]);
      const second = scoreCases(secure, privateCases, authenticated.surfaces, signedIn.results);
      const cases = [...first.scored, ...second.scored];
      const [candidates] = await owner<{ count: number }[]>`
        select count(*)::int as count from redteam_findings
        where workflow_id in (${workflowId}, ${authenticated.workflowId})
          and review_status = 'pending'`;
      const count = (outcome: BenchmarkCase['outcome']): number =>
        cases.filter((entry) => entry.outcome === outcome).length;
      const tp = count('tp');
      const fp = count('fp');
      const fn = count('fn');
      return {
        mode,
        cases,
        tp,
        fp,
        fn,
        tn: count('tn'),
        undecided: count('undecided'),
        unexpected_candidates: [...first.unexpected, ...second.unexpected],
        precision: tp + fp === 0 ? null : tp / (tp + fp),
        recall: tp + fn === 0 ? null : tp / (tp + fn),
        candidates: candidates?.count ?? 0,
        requests: anonymous.requests + writes.requests + signedIn.requests,
        canary_hits: range.canaryHits() + secure.canaryHits(),
        posts: range.requests().filter((entry) => entry.method === 'POST').length,
        non_get_requests_without_opt_in: nonGet,
      };
    });
  } finally {
    await range.close();
    await secure.close();
    await rm(directory, { recursive: true, force: true });
  }
}
