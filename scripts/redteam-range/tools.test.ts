// The bundled-tool lanes with the real katana and nuclei binaries against the range.
//
// These need the binaries and a template snapshot, which only the scanner image ships. Set
// PANOPTES_TEST_REDTEAM_TOOLS=1 together with PANOPTES_SCANNER_KATANA_BIN,
// PANOPTES_SCANNER_NUCLEI_BIN and PANOPTES_SCANNER_NUCLEI_TEMPLATES to run them elsewhere.

import { randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { redteamCrawl, redteamTemplates } from '../../apps/scanner/src/redteam/tools.js';
import { startRange, type Range, type RangeMode } from './range.js';

const enabled = process.env.PANOPTES_TEST_REDTEAM_TOOLS === '1';
const katanaBin = process.env.PANOPTES_SCANNER_KATANA_BIN;
const nucleiBin = process.env.PANOPTES_SCANNER_NUCLEI_BIN;
const templatesRoot = process.env.PANOPTES_SCANNER_NUCLEI_TEMPLATES;
const TIMEOUT_MS = 900_000;

async function keep(name: string, value: unknown): Promise<void> {
  const file = process.env.PANOPTES_RANGE_SCORECARD;
  if (file === undefined || file.length === 0) return;
  await writeFile(`${file}.${name}.json`, `${JSON.stringify(value, null, 2)}\n`);
}

async function seed(owner: Sql, range: Range): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Northwind Ledger range tools', 'Example', 'gray_box', 'Synthetic loopback range')
    returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Range tools', 'internal', 'local', ${range.origin}, 100, true,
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
  for (const entry of range.cases.filter((candidate) => candidate.reach === 'anyone'))
    await owner`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, source)
      values
        (${workflowId}, ${`range-${randomUUID()}`}, 'route', ${entry.path}, ${entry.method},
         ${entry.reach}, ${owner.json(entry.params.map((param) => ({ ...param })))}, 'range')`;
  await requesterFor(owner, workflowId);
  return workflowId;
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

async function withRange<T>(
  mode: RangeMode,
  use: (
    range: Range,
    scanner: Sql,
    owner: Sql,
    scratchDir: string,
    workflowId: string
  ) => Promise<T>
): Promise<T> {
  const range = await startRange({ mode });
  const scratchDir = await mkdtemp(join(tmpdir(), 'redteam-range-tools-'));
  try {
    return await withScannerTestDb(async (scanner, owner) =>
      use(range, scanner, owner, scratchDir, await seed(owner, range))
    );
  } finally {
    await range.close();
    await rm(scratchDir, { recursive: true, force: true });
  }
}

const context = (db: Sql) => ({
  db,
  signal: new AbortController().signal,
  heartbeat: () => Promise.resolve(),
});

describe.skipIf(!enabled || katanaBin === undefined)('katana against the range', () => {
  it(
    'finds the unmapped endpoints and never touches the excluded area or submits a form',
    () =>
      withRange('vulnerable', async (range, scanner, owner, scratchDir, workflowId) => {
        const summary = (await redteamCrawl({ scratchDir, katanaBin: katanaBin! })(
          job(workflowId, { depth: 3, max_requests: 400 }),
          context(scanner)
        )) as Record<string, unknown>;
        const stored = await owner<{ location: string; method: string; params: unknown }[]>`
          select location, method, params from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'katana' order by location, method`;
        await keep('katana', { summary, stored, requests: range.requests().length });
        expect(summary.exit).toBe('exited 0');
        expect(summary.halted).toBeNull();
        expect(range.canaryHits()).toBe(0);
        expect(range.requests().every((entry) => entry.method === 'GET')).toBe(true);
        expect(range.requests().some((entry) => entry.path.startsWith('/admin'))).toBe(false);
        expect(summary.requests).toBe(range.requests().length);
        expect(Number(summary.requests)).toBeLessThanOrEqual(400);
        expect(stored.length).toBeGreaterThan(0);
        expect(stored.some((entry) => entry.location.startsWith('/admin'))).toBe(false);
      }),
    TIMEOUT_MS
  );
});

describe.skipIf(!enabled || nucleiBin === undefined || templatesRoot === undefined)(
  'nuclei against the range',
  () => {
    const candidates = (owner: Sql, workflowId: string) =>
      owner<{ title: string; severity: string; review_status: string }[]>`
        select title, severity, review_status from redteam_findings
        where workflow_id = ${workflowId} order by title`;

    it(
      'reports the exposed repository configuration only where it is exposed',
      async () => {
        for (const mode of ['vulnerable', 'fixed'] as const)
          await withRange(mode, async (range, scanner, owner, scratchDir, workflowId) => {
            const summary = (await redteamTemplates({
              scratchDir,
              nucleiBin: nucleiBin!,
              templatesRoot: templatesRoot!,
            })(
              job(workflowId, { profiles: ['exposures'], max_requests: 6000 }),
              context(scanner)
            )) as Record<string, unknown>;
            const found = await candidates(owner, workflowId);
            await keep(`nuclei-exposures-${mode}`, {
              summary,
              found,
              requests: range.requests().length,
            });
            expect(summary.halted).toBeNull();
            expect(range.canaryHits()).toBe(0);
            expect(range.requests().every((entry) => entry.method === 'GET')).toBe(true);
            expect(found.every((entry) => entry.review_status === 'pending')).toBe(true);
            const git = found.filter((entry) => entry.title.includes('/.git/config'));
            // The fixed range exposes nothing, so any candidate there is a false positive. On
            // the vulnerable range every candidate must name one of the two exposed files.
            if (mode === 'fixed') expect(found).toEqual([]);
            else {
              expect(git.length).toBeGreaterThan(0);
              expect(
                found.filter(
                  (entry) => !entry.title.includes('/.git/config') && !entry.title.includes('/.env')
                )
              ).toEqual([]);
            }
            const [filed] = await owner<{ count: number }[]>`
              select count(*)::int as count from findings`;
            expect(filed?.count).toBe(0);
          });
      },
      TIMEOUT_MS
    );

    it(
      'fuzzes the mapped parameters inside the budget and the scope',
      () =>
        withRange('vulnerable', async (range, scanner, owner, scratchDir, workflowId) => {
          const summary = (await redteamTemplates({
            scratchDir,
            nucleiBin: nucleiBin!,
            templatesRoot: templatesRoot!,
          })(
            job(workflowId, { profiles: ['dast'], max_requests: 4000 }),
            context(scanner)
          )) as Record<string, unknown>;
          const found = await candidates(owner, workflowId);
          await keep('nuclei-dast', { summary, found, requests: range.requests().length });
          expect(range.canaryHits()).toBe(0);
          expect(range.requests().every((entry) => entry.method === 'GET')).toBe(true);
          expect(Number(summary.requests)).toBeLessThanOrEqual(4000);
          expect(found.every((entry) => entry.review_status === 'pending')).toBe(true);
          // Against the ground truth: a candidate is expected at the path of a planted,
          // vulnerable weakness. One decoy is the known exception. Its page shows database
          // error text whatever the request says, and an error-based template cannot tell
          // that from an injection. The native check leaves that page undecided for the
          // same reason; a template match is evidence for a reviewer, not a proof.
          const planted = range.cases.filter(
            (entry) => range.expected(entry.id) === 'vulnerable' && !entry.path.includes('{')
          );
          const decoy = range.cases.find((entry) => entry.id === 'decoy-sql-docs')!;
          // A title is "<template> at <origin><path>", with " (parameter <name>)" after it
          // when the match names one.
          const at = (entry: { path: string }, title: string): boolean => {
            const marker = ` at ${range.origin}${entry.path}`;
            const index = title.indexOf(marker);
            if (index === -1) return false;
            const rest = title.slice(index + marker.length);
            return rest === '' || rest.startsWith(' (parameter ');
          };
          const unexpected = found.filter(
            (candidate) => !planted.some((entry) => at(entry, candidate.title))
          );
          expect(unexpected.filter((candidate) => !at(decoy, candidate.title))).toEqual([]);
          expect(found.length - unexpected.length).toBeGreaterThanOrEqual(5);
        }),
      TIMEOUT_MS
    );
  }
);
