import { randomUUID } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { once } from 'node:events';
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  utimes,
  writeFile,
} from 'node:fs/promises';
import http, {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';
import { describe, expect, it } from 'vitest';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { sealOpaqueSecret } from '@panoptes/models';
import type { JobContext } from '../loop.js';
import { redteamActive } from './active.js';
import { createEgressAuthority } from './egress-cert.js';
import {
  EGRESS_CA_FILE,
  redteamCrawl,
  redteamTemplates,
  runTool,
  type RedteamToolConfig,
  type ToolExit,
  type ToolRun,
} from './tools.js';

interface Target {
  readonly origin: string;
  readonly port: number;
  readonly seen: { method: string; path: string; authorization: string | undefined }[];
  close(): Promise<void>;
}

function handle(seen: Target['seen']) {
  return (request: IncomingMessage, response: ServerResponse): void => {
    const path = (request.url ?? '/').split('?')[0] ?? '/';
    seen.push({
      method: request.method ?? '',
      path,
      authorization: request.headers.authorization,
    });
    request.resume();
    response.writeHead(path === '/missing' ? 404 : 200, { 'content-type': 'text/plain' });
    response.end(path === '/.git/config' ? '[core]\n\trepositoryformatversion = 0\n' : 'ok');
  };
}

function listen(server: Server, scheme: string, seen: Target['seen']): Promise<Target> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        origin: `${scheme}://${scheme === 'https' ? 'localhost' : '127.0.0.1'}:${port}`,
        port,
        seen,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

function startTarget(): Promise<Target> {
  const seen: Target['seen'] = [];
  return listen(createServer(handle(seen)), 'http', seen);
}

function startSecureTarget(authority: ReturnType<typeof createEgressAuthority>): Promise<Target> {
  const seen: Target['seen'] = [];
  const leaf = authority.issue('localhost');
  return listen(
    https.createServer({ key: leaf.keyPem, cert: leaf.certPem }, handle(seen)),
    'https',
    seen
  );
}

/** One request the way a proxied tool sends it. Returns the status the tool would see. */
function throughProxy(
  proxyUrl: string,
  target: string,
  method = 'GET',
  ca?: string
): Promise<number> {
  const proxy = new URL(proxyUrl);
  const url = new URL(target);
  const credential = `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')}`;
  if (url.protocol === 'http:')
    return new Promise((resolve, reject) => {
      const request = http.request(
        {
          host: proxy.hostname,
          port: Number(proxy.port),
          method,
          path: target,
          agent: false,
          headers: { host: url.host, 'proxy-authorization': credential },
        },
        (response) => {
          response.resume();
          response.on('end', () => resolve(response.statusCode ?? 0));
        }
      );
      request.on('error', reject);
      request.end();
    });
  return new Promise((resolve, reject) => {
    const connect = http.request({
      host: proxy.hostname,
      port: Number(proxy.port),
      method: 'CONNECT',
      path: `${url.hostname}:${url.port}`,
      agent: false,
      headers: { host: `${url.hostname}:${url.port}`, 'proxy-authorization': credential },
    });
    connect.on('error', reject);
    connect.on('connect', (_response, socket) => {
      // The client trusts the run's interception authority, which the lane leaves in its home.
      const secure = tls.connect({ socket, servername: url.hostname, ca });
      secure.on('error', reject);
      let text = '';
      secure.on('data', (chunk: Buffer) => {
        text += chunk.toString('latin1');
      });
      secure.on('end', () => resolve(Number(/^HTTP\/1\.1 ([0-9]{3})/.exec(text)?.[1] ?? 0)));
      secure.write(
        `${method} ${url.pathname}${url.search} HTTP/1.1\r\nhost: ${url.host}\r\nconnection: close\r\n\r\n`
      );
    });
    connect.end();
  });
}

interface Recorded {
  command: string;
  args: readonly string[];
  home: string;
}

/**
 * Stands in for a bundled binary: sends the given requests through the proxy, prints `stdout`.
 * A tool that is to end in another way than with exit code 0 returns its whole exit.
 */
function fakeTool(
  recorded: Recorded[],
  behave: (proxyUrl: string, run: ToolRun) => Promise<string | ToolExit>
): (run: ToolRun) => Promise<ToolExit> {
  return async (run) => {
    recorded.push({ command: run.command, args: run.args, home: run.home });
    // nuclei gets a file that holds the proxy URL, katana a configuration file that names it.
    const flag = run.args.indexOf('-proxy');
    const file = run.args[(flag === -1 ? run.args.indexOf('-config') : flag) + 1] ?? '';
    const text = (await readFile(file, 'utf8')).trim();
    const proxyUrl = text.startsWith('proxy: ') ? (JSON.parse(text.slice(7)) as string) : text;
    if (run.signal.aborted) return { kind: 'aborted', stdout: '' };
    const stdout = await behave(proxyUrl, run);
    if (typeof stdout !== 'string') return stdout;
    if (run.signal.aborted) return { kind: 'aborted', stdout };
    return { kind: 'exited', code: 0, stdout };
  };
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

async function seed(
  owner: Sql,
  origin: string,
  options: {
    mode?: string;
    scopes?: { pattern: string; exclude?: boolean }[];
    environment?: string;
  } = {}
): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic tool lane', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Tool workflow', 'internal', ${options.environment ?? 'local'}, ${origin},
       100, true, ${options.mode ?? 'offensive'}, false) returning id`;
  const workflowId = workflow!.id;
  for (const scope of options.scopes ?? [
    { pattern: `${origin}/*` },
    { pattern: origin },
    { pattern: `${origin}/admin/*`, exclude: true },
  ])
    await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
      values (${workflowId}, ${scope.pattern}, ${scope.exclude ?? false})`;
  await owner`
    insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, params, source)
    values (${workflowId}, ${`tool-${randomUUID()}`}, 'route', '/search', 'GET', 'anyone',
      ${owner.json([{ name: 'q', in: 'query', tags: ['example:ledger'] }])}, 'test')`;
  await requesterFor(owner, workflowId);
  return workflowId;
}

function job(workflowId: string, input: Record<string, unknown> = {}): Job {
  const requested_by = { account_id: requesters.get(workflowId) ?? UNKNOWN_REQUESTER };
  return {
    payload: {
      text: JSON.stringify({ workflow_id: workflowId, acknowledged: true, requested_by, ...input }),
    },
  } as unknown as Job;
}

function context(db: Sql): JobContext {
  return { db, signal: new AbortController().signal, heartbeat: () => Promise.resolve() };
}

async function scratch(): Promise<string> {
  return mkdtemp(join(tmpdir(), 'redteam-tools-test-'));
}

async function administrator(owner: Sql): Promise<string> {
  const [row] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
  return row!.id;
}

/** The notes an assessment left in the workflow evidence, oldest first. */
async function assessmentNotes(owner: Sql, workflowId: string): Promise<string[]> {
  const rows = await owner<{ summary: string }[]>`
    select summary from redteam_evidence
    where workflow_id = ${workflowId} and request_meta ->> 'assessment' = 'true'
    order by created_at, id`;
  return rows.map((row) => row.summary);
}

/** The summaries the lanes themselves left in the workflow evidence, oldest first. */
async function laneEvidence(
  owner: Sql,
  workflowId: string
): Promise<{ summary: string; response_meta: Record<string, unknown> }[]> {
  return owner<{ summary: string; response_meta: Record<string, unknown> }[]>`
    select summary, response_meta from redteam_evidence
    where workflow_id = ${workflowId} and request_meta ->> 'tool' is not null
    order by created_at, id`;
}

const line = (value: unknown): string => JSON.stringify(value);
type Summary = Record<string, unknown>;
const BUDGET_USED = 'The request budget of this run is used up.';
const STAGE_FAILED_NOTE = 'The stage failed. The scan job has the reason.';
const ACTIVE_STEP = {
  stage: 'active',
  coverage: 'full',
  include_mutating: false,
  max_requests: 500,
};

describe('red-team crawl lane', () => {
  it('stores only in-scope, unmapped endpoints for review and refuses the rest at the proxy', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const statuses: Record<string, number> = {};
        const run = fakeTool(recorded, async (proxyUrl) => {
          for (const [name, url, method] of [
            ['home', `${target.origin}/`, 'GET'],
            ['report', `${target.origin}/reports/summary?year=2026`, 'GET'],
            ['excluded', `${target.origin}/admin/purge`, 'GET'],
            ['foreign', 'http://burpsuite/', 'GET'],
            ['other-port', `http://127.0.0.1:${target.port + 1}/x`, 'GET'],
            ['write', `${target.origin}/api/feedback`, 'POST'],
            ['delete', `${target.origin}/reports/summary`, 'DELETE'],
            // A framework could act on the named method, so none of these is sent.
            ['override-delete', `${target.origin}/reports/summary?_method=DELETE`, 'GET'],
            ['override-put', `${target.origin}/reports/summary?_method=put`, 'GET'],
            ['override-unknown', `${target.origin}/reports/summary?_method=TRACE`, 'GET'],
            // Every value counts, whichever one a target would read.
            [
              'override-second',
              `${target.origin}/reports/summary?_method=GET&_method=DELETE`,
              'GET',
            ],
          ] as const)
            statuses[name] = await throughProxy(proxyUrl, url, method);
          return [
            line({ request: { method: 'GET', endpoint: `${target.origin}/` } }),
            line({
              request: { method: 'GET', endpoint: `${target.origin}/reports/summary?year=2026` },
            }),
            line({ request: { method: 'GET', endpoint: `${target.origin}/search?q=ledger` } }),
            line({ request: { method: 'GET', endpoint: `${target.origin}/admin/purge` } }),
            line({ request: { method: 'GET', endpoint: 'http://elsewhere.example.test/x?y=1' } }),
            line({
              request: { method: 'GET', endpoint: `${target.origin}/contact` },
              response: {
                forms: [
                  {
                    method: 'POST',
                    action: `${target.origin}/api/feedback`,
                    parameters: ['message'],
                  },
                ],
              },
            }),
          ].join('\n');
        });
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run })(
          job(workflowId, { depth: 2 }),
          context(scanner)
        )) as Summary;
        expect(statuses).toEqual({
          home: 200,
          report: 200,
          excluded: 403,
          foreign: 403,
          'other-port': 403,
          write: 403,
          delete: 403,
          'override-delete': 403,
          'override-put': 403,
          'override-unknown': 403,
          'override-second': 403,
        });
        expect(target.seen.map((entry) => `${entry.method} ${entry.path}`)).toEqual([
          'GET /',
          'GET /reports/summary',
        ]);
        expect(summary).toMatchObject({
          tool: 'katana',
          exit: 'exited 0',
          halted: null,
          requests: 2,
          forwarded: 2,
          refused: 9,
          surfaces_for_review: 4,
        });
        expect(summary.refusal_reasons).toEqual({
          'The target is outside the engagement scope.': 1,
          'The target is outside the origins selected for this run.': 2,
          'Write methods need the include_mutating option.': 1,
          'DELETE is never sent by active checks.': 1,
        });
        const stored = await owner<
          {
            location: string;
            method: string;
            review_status: string;
            source: string;
            params: unknown;
          }[]
        >`select location, method, review_status, source, params from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'katana' order by location, method`;
        expect(stored).toEqual([
          { location: '/', method: 'GET', review_status: 'pending', source: 'katana', params: [] },
          {
            location: '/api/feedback',
            method: 'POST',
            review_status: 'pending',
            source: 'katana',
            params: [{ name: 'message', in: 'form', tags: [] }],
          },
          {
            location: '/contact',
            method: 'GET',
            review_status: 'pending',
            source: 'katana',
            params: [],
          },
          {
            location: '/reports/summary',
            method: 'GET',
            review_status: 'pending',
            source: 'katana',
            params: [{ name: 'year', in: 'query', tags: ['example:2026'] }],
          },
        ]);
        // The tool was started with our argument vector, and its scratch home is gone.
        expect(recorded).toHaveLength(1);
        expect(recorded[0]?.command).toBe('/opt/fake/katana');
        expect(recorded[0]?.args).toContain('-fx');
        expect(recorded[0]?.args.join(' ')).not.toContain('panoptes:');
        expect(recorded[0]?.args).not.toContain('-aff');
        expect(recorded[0]?.args[recorded[0].args.indexOf('-d') + 1]).toBe('2');
        expect(await readdir(scratchDir)).toEqual([]);
        const [evidence] = await owner<{ summary: string }[]>`
          select summary from redteam_evidence where workflow_id = ${workflowId}`;
        expect(evidence?.summary).toBe(
          'Crawl with katana: 2 requests, 7 endpoints seen, 4 new surfaces stored for review. 4 discovered surfaces still wait for review.'
        );
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('continues an assessment: accepts what it found when asked and queues the next stage', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          return line({
            request: { method: 'GET', endpoint: `${target.origin}/reports/summary?year=2026` },
          });
        });
        const handler = redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run });
        const steps = [
          { stage: 'active', coverage: 'full', include_mutating: false, max_requests: 500 },
          {
            stage: 'templates',
            profiles: ['exposures'],
            include_mutating: false,
            max_requests: 900,
          },
        ];
        const accepting = await seed(owner, target.origin);
        const requester = { account_id: await administrator(owner) };
        const summary = (await handler(
          job(accepting, {
            pipeline: { accept_discovered: true, steps },
            requested_by: requester,
          }),
          context(scanner)
        )) as Summary;
        expect(summary).toMatchObject({
          surfaces_for_review: 1,
          accepted_surfaces: 1,
          next_stage: 'active',
        });
        const [surface] = await owner<{ id: string; review_status: string }[]>`
          select id, review_status from redteam_surfaces
          where workflow_id = ${accepting} and source = 'katana'`;
        expect(surface?.review_status).toBe('accepted');
        // An accepted surface is planned at once, so the next stage has checks to run.
        const [planned] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_checks where surface_id = ${surface!.id}`;
        expect(planned?.count).toBeGreaterThan(0);
        const queued = await owner<{ kind: string; payload: unknown; max_attempts: number }[]>`
          select kind, payload, max_attempts from scan_jobs where kind like 'redteam.%'`;
        expect(queued).toEqual([
          {
            kind: 'redteam.active',
            max_attempts: 1,
            payload: {
              workflow_id: accepting,
              acknowledged: true,
              coverage: 'full',
              include_mutating: false,
              // The step named no delay option, so the active stage gets the default.
              include_timing: true,
              max_requests: 500,
              pipeline: { accept_discovered: true, steps: [steps[1]] },
              // The next stage answers for the same requester.
              requested_by: requester,
            },
          },
        ]);
        expect(await assessmentNotes(owner, accepting)).toEqual([
          'The crawl stage accepted 1 discovered surfaces, as the assessment asked.',
        ]);
        // Without the opt-in the discovery waits for a person, and the chain still continues.
        const reviewing = await seed(owner, target.origin);
        const held = (await handler(
          job(reviewing, { pipeline: { accept_discovered: false, steps: [steps[1]] } }),
          context(scanner)
        )) as Summary;
        expect(held).toMatchObject({ accepted_surfaces: 0, next_stage: 'templates' });
        const [pending] = await owner<{ review_status: string }[]>`
          select review_status from redteam_surfaces
          where workflow_id = ${reviewing} and source = 'katana'`;
        expect(pending?.review_status).toBe('pending');
        // A stage that lost its consent neither accepts nor continues.
        const revoked = await seed(owner, target.origin);
        const late = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          await owner`update redteam_workflows set execution_mode = 'hybrid' where id = ${revoked}`;
          return line({ request: { method: 'GET', endpoint: `${target.origin}/late` } });
        });
        const stoppedRun = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: late })(
          job(revoked, { pipeline: { accept_discovered: true, steps } }),
          context(scanner)
        )) as Summary;
        expect(stoppedRun).toMatchObject({ accepted_surfaces: 0, next_stage: null });
        const [jobs] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs
          where kind like 'redteam.%' and payload ->> 'workflow_id' = ${revoked}`;
        expect(jobs?.count).toBe(0);
        // Where the chain ended, and why, is in the workflow evidence.
        expect(await assessmentNotes(owner, revoked)).toEqual([
          'The assessment ended at the crawl stage: The workflow consent, mode or target changed. The active and templates stages did not run.',
        ]);
        // The last stage of a chain says that the assessment is finished.
        const last = await seed(owner, target.origin);
        await handler(
          job(last, { pipeline: { accept_discovered: false, steps: [] } }),
          context(scanner)
        );
        expect(await assessmentNotes(owner, last)).toEqual([
          'The assessment finished with the crawl stage.',
        ]);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('ends a run and its chain when the requester loses the authority', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const steps = [
          { stage: 'active', coverage: 'full', include_mutating: false, max_requests: 500 },
        ];
        const workflowId = await seed(owner, target.origin);
        const accountId = await administrator(owner);
        const statuses: number[] = [];
        const run = fakeTool([], async (proxyUrl) => {
          statuses.push(await throughProxy(proxyUrl, `${target.origin}/`));
          await owner`update accounts set role = 'member' where id = ${accountId}`;
          // The refusal ends the run, so the proxy may close before it answers.
          statuses.push(await throughProxy(proxyUrl, `${target.origin}/reports`).catch(() => 0));
          return line({ request: { method: 'GET', endpoint: `${target.origin}/reports` } });
        });
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run })(
          job(workflowId, {
            pipeline: { accept_discovered: true, steps },
            requested_by: { account_id: accountId },
          }),
          context(scanner)
        )) as Summary;
        expect(statuses[0]).toBe(200);
        expect(statuses[1]).not.toBe(200);
        expect(target.seen.map((entry) => entry.path)).toEqual(['/']);
        expect(summary).toMatchObject({
          halted: 'The requester of this run may no longer run active tests.',
          surfaces_for_review: 0,
          accepted_surfaces: 0,
          next_stage: null,
        });
        const [stored] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'katana'`;
        expect(stored?.count).toBe(0);
        const [jobs] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs where kind like 'redteam.%'`;
        expect(jobs?.count).toBe(0);
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The assessment ended at the crawl stage: The requester of this run may no longer run active tests. The active stage did not run.',
        ]);
        // A requester who lost the authority while the stage finished cleanly is caught when
        // the next stage would be queued: nothing is accepted and nothing is queued.
        const second = await seed(owner, target.origin);
        const late = await administrator(owner);
        const clean = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          await owner`update accounts set disabled_at = now() where id = ${late}`;
          return line({ request: { method: 'GET', endpoint: `${target.origin}/reports` } });
        });
        const ended = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: clean })(
          job(second, {
            pipeline: { accept_discovered: true, steps },
            requested_by: { account_id: late },
          }),
          context(scanner)
        )) as Summary;
        expect(ended).toMatchObject({
          halted: null,
          surfaces_for_review: 1,
          accepted_surfaces: 0,
          next_stage: null,
        });
        const [pending] = await owner<{ review_status: string }[]>`
          select review_status from redteam_surfaces
          where workflow_id = ${second} and source = 'katana'`;
        expect(pending?.review_status).toBe('pending');
        expect(await assessmentNotes(owner, second)).toEqual([
          'The assessment ended at the crawl stage: The requester of this run may no longer run active tests. The active stage did not run.',
        ]);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('says where a chain ended when the next stage is taken, cannot start or fails', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const active = {
          stage: 'active',
          coverage: 'full',
          include_mutating: false,
          max_requests: 500,
        };
        const pipeline = { accept_discovered: false, steps: [active] };
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          return '';
        });
        // A run of the next stage that someone queued on its own holds the place. It carries
        // no pipeline, so the summary must not claim that the chain continues.
        const taken = await seed(owner, target.origin);
        await owner`
          insert into scan_jobs (kind, payload, dedupe_key, max_attempts, lease_seconds)
          values ('redteam.active', ${owner.json({ workflow_id: taken, acknowledged: true })},
            ${`redteam:active:${taken}`}, 1, 1800)`;
        const held = (await redteamCrawl({ scratchDir, katanaBin: '/x', run })(
          job(taken, { pipeline }),
          context(scanner)
        )) as Summary;
        expect(held).toMatchObject({ next_stage: null });
        const [jobs] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs
          where kind = 'redteam.active' and payload ->> 'workflow_id' = ${taken}`;
        expect(jobs?.count).toBe(1);
        expect(await assessmentNotes(owner, taken)).toEqual([
          'The assessment ended at the crawl stage: A run of the next stage was already queued or running for this workflow. The active stage did not run.',
        ]);
        // A scanner without the crawler: the job fails, and the chain goes on with the stage
        // that does not need it.
        const bare = await seed(owner, target.origin);
        await expect(
          redteamCrawl({ scratchDir, run })(job(bare, { pipeline }), context(scanner))
        ).rejects.toThrow('the katana binary is not configured for this scanner');
        const next = await owner<{ kind: string; payload: { pipeline: unknown } }[]>`
          select kind, payload from scan_jobs
          where kind like 'redteam.%' and payload ->> 'workflow_id' = ${bare}`;
        expect(next).toEqual([
          expect.objectContaining({
            kind: 'redteam.active',
            payload: expect.objectContaining({
              pipeline: { accept_discovered: false, steps: [] },
            }) as unknown,
          }),
        ]);
        expect(await assessmentNotes(owner, bare)).toEqual([
          'The crawl stage could not start. The assessment continues with the active stage.',
        ]);
        // With no stage left, a stage that cannot start ends the chain with that reason.
        const alone = await seed(owner, target.origin);
        await expect(
          redteamCrawl({ scratchDir, run })(
            job(alone, { pipeline: { accept_discovered: false, steps: [] } }),
            context(scanner)
          )
        ).rejects.toThrow('the katana binary is not configured for this scanner');
        expect(await assessmentNotes(owner, alone)).toEqual([
          'The assessment ended at the crawl stage: The stage could not start.',
        ]);
        // Any other failure ends the chain, and the workflow says so.
        const broken = await seed(owner, target.origin);
        await expect(
          redteamCrawl({ scratchDir, katanaBin: '/x', run })(
            job(broken, { pipeline, principal_id: randomUUID() }),
            context(scanner)
          )
        ).rejects.toThrow('the selected principal is missing or has no sealed authorization');
        expect(await assessmentNotes(owner, broken)).toEqual([
          'The assessment ended at the crawl stage: The stage failed. The scan job has the reason. The active stage did not run.',
        ]);
        const [after] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs
          where kind like 'redteam.%' and payload ->> 'workflow_id' = ${broken}`;
        expect(after?.count).toBe(0);
        // A run that is not part of an assessment leaves no such note.
        const single = await seed(owner, target.origin);
        await redteamCrawl({ scratchDir, katanaBin: '/x', run })(job(single), context(scanner));
        expect(await assessmentNotes(owner, single)).toEqual([]);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('does not run a job that names no requester', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        await mkdir(join(root, 'http', 'exposures'), { recursive: true });
        const run = fakeTool([], async (proxyUrl) => {
          // A refusal that ends the run may close the proxy before it answers.
          await throughProxy(proxyUrl, `${target.origin}/`).catch(() => 0);
          return '';
        });
        const anonymous = {
          payload: { text: JSON.stringify({ workflow_id: workflowId, acknowledged: true }) },
        } as unknown as Job;
        const config = {
          scratchDir: join(root, 'scratch'),
          katanaBin: '/opt/fake/katana',
          nucleiBin: '/opt/fake/nuclei',
          templatesRoot: root,
          run,
        };
        for (const handler of [redteamCrawl(config), redteamTemplates(config), redteamActive()])
          await expect(handler(anonymous, context(scanner))).rejects.toThrow(
            'the job payload does not name what this job needs'
          );
        expect(target.seen).toEqual([]);
        // A requester that does not exist is refused at the first request, and the run ends.
        const unknown = (await redteamCrawl(config)(
          job(workflowId, { requested_by: { account_id: randomUUID() } }),
          context(scanner)
        )) as Summary;
        expect(unknown).toMatchObject({
          halted: 'The requester of this run may no longer run active tests.',
          surfaces_for_review: 0,
        });
        expect(target.seen).toEqual([]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('ends the run and keeps nothing once consent is withdrawn', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const statuses: number[] = [];
        const run = fakeTool([], async (proxyUrl, toolRun) => {
          statuses.push(await throughProxy(proxyUrl, `${target.origin}/one`));
          await owner`update redteam_workflows set write_acknowledged = false where id = ${workflowId}`;
          statuses.push(await throughProxy(proxyUrl, `${target.origin}/two`).catch(() => 0));
          expect(toolRun.signal.aborted).toBe(true);
          return line({ request: { method: 'GET', endpoint: `${target.origin}/one` } });
        });
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run })(
          job(workflowId),
          context(scanner)
        )) as Summary;
        expect(statuses[0]).toBe(200);
        expect(statuses[1]).not.toBe(200);
        expect(target.seen.map((entry) => entry.path)).toEqual(['/one']);
        expect(summary).toMatchObject({
          exit: 'aborted',
          halted: 'The workflow consent, mode or target changed.',
          surfaces_for_review: 0,
        });
        const [stored] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'katana'`;
        expect(stored?.count).toBe(0);
        expect(
          (await redteamCrawl({ scratchDir, katanaBin: '/x', run })(
            job(workflowId),
            context(scanner)
          )) as Summary
        ).toEqual({ skipped: 1, reason: 'write_not_acknowledged' });
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('adds a sealed principal at the proxy over HTTPS so the tool never holds it', () =>
    withScannerTestDb(async (scanner, owner) => {
      const authority = createEgressAuthority();
      const target = await startSecureTarget(authority);
      const scratchDir = await scratch();
      const key = Buffer.alloc(32, 5);
      const keyFile = join(scratchDir, 'host-key');
      await writeFile(keyFile, key, { mode: 0o400 });
      const secret = 'Bearer synthetic-tool-principal';
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin, {
          scopes: [{ pattern: `localhost:${target.port}` }],
        });
        const sealed = sealOpaqueSecret(`redteam-principal:${workflowId}:avery`, secret, key);
        const [principal] = await owner<{ id: string }[]>`
          insert into redteam_principals
            (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
             authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values
            (${workflowId}, 'avery', 'user', 'northwind', ${sealed.iv}, ${sealed.ciphertext},
             ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint}) returning id`;
        let status = 0;
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          const ca = await readFile(join(toolRun.home, EGRESS_CA_FILE), 'utf8');
          status = await throughProxy(proxyUrl, `${target.origin}/account`, 'GET', ca);
          return '';
        });
        const toolScratch = join(scratchDir, 'work');
        await mkdir(toolScratch);
        const summary = (await redteamCrawl({
          scratchDir: toolScratch,
          katanaBin: '/opt/fake/katana',
          run,
          env: { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: keyFile },
          upstreamCa: authority.certPem,
        })(job(workflowId, { principal_id: principal!.id }), context(scanner))) as Summary;
        expect(status).toBe(200);
        expect(target.seen).toEqual([{ method: 'GET', path: '/account', authorization: secret }]);
        expect(JSON.stringify(recorded)).not.toContain('synthetic-tool-principal');
        expect(JSON.stringify(summary)).not.toContain('synthetic-tool-principal');
        expect(summary.principal).toBe('avery');
        const stored = JSON.stringify(
          await owner`select * from redteam_evidence where workflow_id = ${workflowId}`
        );
        expect(stored).not.toContain('synthetic-tool-principal');
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('refuses a principal on a plain HTTP origin and a scanner without the binary', () =>
    withScannerTestDb(async (scanner, owner) => {
      const scratchDir = await scratch();
      try {
        const workflowId = await seed(owner, 'http://127.0.0.1:9');
        const [principal] = await owner<{ id: string }[]>`
          insert into redteam_principals
            (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
             authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values
            (${workflowId}, 'avery', 'user', 'northwind', ${Buffer.alloc(12)}, ${Buffer.alloc(16)},
             ${Buffer.alloc(16)}, 'Configured', ${'a'.repeat(64)}) returning id`;
        const run = fakeTool([], () => Promise.resolve(''));
        await expect(
          redteamCrawl({ scratchDir, katanaBin: '/x', run })(
            job(workflowId, { principal_id: principal!.id }),
            context(scanner)
          )
        ).rejects.toThrow('a principal can be used only when every selected origin is HTTPS');
        await expect(
          redteamCrawl({ scratchDir })(job(workflowId), context(scanner))
        ).rejects.toThrow('the katana binary is not configured for this scanner');
        await expect(
          redteamCrawl({
            scratchDir,
            katanaBin: '/x',
            run: () => Promise.resolve({ kind: 'missing', stdout: '' }),
          })(job(workflowId), context(scanner))
        ).rejects.toThrow('the katana binary is not installed');
        expect(await readdir(scratchDir)).toEqual([]);
        // The workflow says why nothing ran; the operator does not have to find the failed job.
        const notes = await owner<{ summary: string }[]>`
          select summary from redteam_evidence where workflow_id = ${workflowId} order by created_at`;
        expect(notes.map((entry) => entry.summary)).toEqual([
          'Crawl with katana could not start: the katana binary is not configured for this scanner.',
          'Crawl with katana could not start: the katana binary is not installed.',
        ]);
      } finally {
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('stops the crawler at the request budget and keeps what it found', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const statuses: number[] = [];
        let stoppedAt = -1;
        const run = fakeTool([], async (proxyUrl, toolRun) => {
          for (let index = 0; index < 13; index += 1) {
            statuses.push(await throughProxy(proxyUrl, `${target.origin}/c${index}`));
            if (toolRun.signal.aborted && stoppedAt === -1) stoppedAt = index;
          }
          return [0, 1]
            .map((index) =>
              line({ request: { method: 'GET', endpoint: `${target.origin}/c${index}` } })
            )
            .join('\n');
        });
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run })(
          job(workflowId, {
            max_requests: 10,
            pipeline: { accept_discovered: false, steps: [ACTIVE_STEP] },
          }),
          context(scanner)
        )) as Summary;
        // The eleventh request is the first refusal, and it stops the tool. The run itself is
        // not ended: the proxy still answers, the output is kept and the chain goes on.
        expect(statuses.filter((status) => status === 200)).toHaveLength(10);
        expect(stoppedAt).toBe(10);
        expect(summary).toMatchObject({
          exit: 'aborted',
          halted: null,
          stopped: BUDGET_USED,
          abnormal_exit: null,
          requests: 10,
          surfaces_for_review: 2,
          next_stage: 'active',
        });
        expect(summary.refusal_reasons).toEqual({ [BUDGET_USED]: 3 });
        const [evidence] = await laneEvidence(owner, workflowId);
        expect(evidence?.summary).toBe(
          `Crawl with katana: 10 requests, 2 endpoints seen, 2 new surfaces stored for review. ${BUDGET_USED} 2 discovered surfaces still wait for review.`
        );
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('fails when the crawler broke before it reached the target and keeps a partial result', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const pipeline = { accept_discovered: false, steps: [ACTIVE_STEP] };
        const exits: ToolExit[] = [
          { kind: 'exited', code: 2, stdout: '' },
          { kind: 'killed', stdout: '' },
          { kind: 'oversize', stdout: 'x' },
        ];
        for (const exit of exits) {
          const workflowId = await seed(owner, target.origin);
          const label = exit.kind === 'exited' ? 'exited 2' : exit.kind;
          await expect(
            redteamCrawl({
              scratchDir,
              katanaBin: '/x',
              run: fakeTool([], () => Promise.resolve(exit)),
            })(job(workflowId, { pipeline }), context(scanner))
          ).rejects.toThrow(
            `the crawler ended with an error before it reached the target (${label})`
          );
          // The job failed, so the chain ends with a note, and no summary claims a clean crawl.
          expect(await assessmentNotes(owner, workflowId)).toEqual([
            `The assessment ended at the crawl stage: ${STAGE_FAILED_NOTE} The active stage did not run.`,
          ]);
          expect(await laneEvidence(owner, workflowId)).toEqual([]);
        }
        expect(target.seen).toEqual([]);
        const [queued] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs where kind like 'redteam.%'`;
        expect(queued?.count).toBe(0);
        // A crawler that broke after it reached the target leaves a partial result, marked so.
        const partial = await seed(owner, target.origin);
        const broke = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          return {
            kind: 'exited',
            code: 2,
            stdout: line({ request: { method: 'GET', endpoint: `${target.origin}/reports` } }),
          };
        });
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: broke })(
          job(partial, { pipeline }),
          context(scanner)
        )) as Summary;
        expect(summary).toMatchObject({
          exit: 'exited 2',
          halted: null,
          stopped: 'The tool ended early (exited 2).',
          abnormal_exit: 'exited 2',
          surfaces_for_review: 1,
          next_stage: 'active',
        });
        const [evidence] = await laneEvidence(owner, partial);
        expect(evidence?.summary).toBe(
          'Crawl with katana: 1 requests, 1 endpoints seen, 1 new surfaces stored for review. The tool ended abnormally (exited 2); the result is partial. 1 discovered surfaces still wait for review.'
        );
        // A binary that is present but cannot be executed is a tool that could not start.
        const unusable = join(scratchDir, 'katana-without-exec-bit');
        await writeFile(unusable, '#!/bin/sh\nexit 0\n', { mode: 0o600 });
        const blocked = await seed(owner, target.origin);
        await expect(
          redteamCrawl({ scratchDir: join(scratchDir, 'work'), katanaBin: unusable })(
            job(blocked, { pipeline }),
            context(scanner)
          )
        ).rejects.toThrow('the katana binary is not installed');
        expect((await laneEvidence(owner, blocked)).map((entry) => entry.summary)).toEqual([
          'Crawl with katana could not start: the katana binary is not installed.',
        ]);
        expect(await assessmentNotes(owner, blocked)).toEqual([
          'The crawl stage could not start. The assessment continues with the active stage.',
        ]);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('writes its summary before the chain moves, and says so when the chain cannot move', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        await mkdir(join(root, 'http', 'exposures'), { recursive: true });
        const config: RedteamToolConfig = {
          scratchDir: join(root, 'scratch'),
          katanaBin: '/opt/fake/katana',
          nucleiBin: '/opt/fake/nuclei',
          templatesRoot: root,
          run: fakeTool([], async (proxyUrl) => {
            await throughProxy(proxyUrl, `${target.origin}/`);
            return line({ request: { method: 'GET', endpoint: `${target.origin}/reports` } });
          }),
        };
        const pipeline = { accept_discovered: true, steps: [ACTIVE_STEP] };
        // What the chain did next is in the returned summary only: the evidence row is written
        // before the next stage is queued.
        const first = await seed(owner, target.origin);
        const summary = (await redteamCrawl(config)(
          job(first, { pipeline }),
          context(scanner)
        )) as Summary;
        expect(summary).toMatchObject({ accepted_surfaces: 1, next_stage: 'active' });
        const [row] = await laneEvidence(owner, first);
        expect(row?.response_meta).toMatchObject({ tool: 'katana', surfaces_for_review: 1 });
        expect(row?.response_meta).not.toHaveProperty('next_stage');
        expect(row?.response_meta).not.toHaveProperty('accepted_surfaces');
        // The summary cannot be written: nothing is queued, so the note that the chain ended
        // is true.
        await owner.unsafe(`
          create function test_refuse_lane_summary() returns trigger language plpgsql as $$
          begin
            if new.request_meta ->> 'tool' is not null and new.response_meta ? 'requests' then
              raise exception 'synthetic evidence failure';
            end if;
            return new;
          end $$;
          create trigger test_refuse_lane_summary before insert on redteam_evidence
            for each row execute function test_refuse_lane_summary();`);
        const crawl = await seed(owner, target.origin);
        await expect(
          redteamCrawl(config)(job(crawl, { pipeline }), context(scanner))
        ).rejects.toThrow();
        expect(await assessmentNotes(owner, crawl)).toEqual([
          `The assessment ended at the crawl stage: ${STAGE_FAILED_NOTE} The active stage did not run.`,
        ]);
        const templates = await seed(owner, target.origin);
        await expect(
          redteamTemplates(config)(
            job(templates, {
              profiles: ['exposures'],
              pipeline: { accept_discovered: false, steps: [] },
            }),
            context(scanner)
          )
        ).rejects.toThrow();
        // Without the fix this would read "The assessment finished with the templates stage."
        expect(await assessmentNotes(owner, templates)).toEqual([
          `The assessment ended at the templates stage: ${STAGE_FAILED_NOTE}`,
        ]);
        const [queued] = await owner<{ count: number }[]>`
          select count(*)::int as count from scan_jobs
          where kind like 'redteam.%' and payload ->> 'workflow_id' in (${crawl}, ${templates})`;
        expect(queued?.count).toBe(0);
        // Discoveries are not accepted either, because acceptance belongs to the same step.
        const [pending] = await owner<{ review_status: string }[]>`
          select review_status from redteam_surfaces
          where workflow_id = ${crawl} and source = 'katana'`;
        expect(pending?.review_status).toBe('pending');
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('ends the chain with a note when a stage that cannot start cannot queue the next one', () =>
    withScannerTestDb(async (scanner, owner) => {
      const scratchDir = await scratch();
      try {
        const workflowId = await seed(owner, 'http://127.0.0.1:9');
        await owner.unsafe(`
          create function test_refuse_job() returns trigger language plpgsql as $$
          begin raise exception 'synthetic queue failure'; end $$;
          create trigger test_refuse_job before insert on scan_jobs
            for each row execute function test_refuse_job();`);
        await expect(
          redteamCrawl({ scratchDir })(
            job(workflowId, { pipeline: { accept_discovered: false, steps: [ACTIVE_STEP] } }),
            context(scanner)
          )
        ).rejects.toThrow('the katana binary is not configured for this scanner');
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The crawl stage could not start. The assessment continues with the active stage.',
          'The assessment ended at the crawl stage: The stage could not start. The active stage did not run.',
        ]);
      } finally {
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('sends the sealed principal to the origin of the base URL only', () =>
    withScannerTestDb(async (scanner, owner) => {
      const authority = createEgressAuthority();
      const target = await startSecureTarget(authority);
      // Another origin that the scope selects, as a service that a third party hosts would be.
      const partner = await startSecureTarget(authority);
      const scratchDir = await scratch();
      const key = Buffer.alloc(32, 7);
      const keyFile = join(scratchDir, 'host-key');
      await writeFile(keyFile, key, { mode: 0o400 });
      const secret = 'Bearer synthetic-base-origin-principal';
      try {
        const workflowId = await seed(owner, target.origin, {
          scopes: [
            { pattern: `localhost:${target.port}` },
            { pattern: `localhost:${partner.port}` },
          ],
        });
        await owner`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${workflowId}, ${`tool-${randomUUID()}`}, 'route', ${`${partner.origin}/shared`},
            'GET', 'anyone', '[]'::jsonb, 'test')`;
        const sealed = sealOpaqueSecret(`redteam-principal:${workflowId}:avery`, secret, key);
        const [principal] = await owner<{ id: string }[]>`
          insert into redteam_principals
            (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
             authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values
            (${workflowId}, 'avery', 'user', 'northwind', ${sealed.iv}, ${sealed.ciphertext},
             ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint}) returning id`;
        const statuses: number[] = [];
        const run = fakeTool([], async (proxyUrl, toolRun) => {
          const ca = await readFile(join(toolRun.home, EGRESS_CA_FILE), 'utf8');
          for (const url of [`${target.origin}/account`, `${partner.origin}/shared`])
            statuses.push(await throughProxy(proxyUrl, url, 'GET', ca));
          return '';
        });
        const config: RedteamToolConfig = {
          scratchDir: join(scratchDir, 'work'),
          katanaBin: '/opt/fake/katana',
          run,
          env: { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: keyFile },
          upstreamCa: authority.certPem,
        };
        const summary = (await redteamCrawl(config)(
          job(workflowId, { principal_id: principal!.id }),
          context(scanner)
        )) as Summary;
        expect(statuses).toEqual([200, 200]);
        expect(summary).toMatchObject({ forwarded: 2, refused: 0, principal: 'avery' });
        expect(target.seen).toEqual([{ method: 'GET', path: '/account', authorization: secret }]);
        // The other origin is tested, but without the credential.
        expect(partner.seen).toEqual([
          { method: 'GET', path: '/shared', authorization: undefined },
        ]);
        // The template lane follows the same rule, and the principal is part of what a run is
        // allowed to do: a run without it does not continue a run with it.
        const templatesRoot = join(scratchDir, 'templates');
        await mkdir(join(templatesRoot, 'http', 'exposures'), { recursive: true });
        const templates = redteamTemplates({
          ...config,
          nucleiBin: '/opt/fake/nuclei',
          templatesRoot,
        });
        const signedIn = (await templates(
          job(workflowId, { profiles: ['exposures'], principal_id: principal!.id }),
          context(scanner)
        )) as Summary;
        const anonymous = (await templates(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(target.seen.map((entry) => entry.authorization)).toEqual([
          secret,
          secret,
          undefined,
        ]);
        expect(partner.seen.map((entry) => entry.authorization)).toEqual([
          undefined,
          undefined,
          undefined,
        ]);
        expect(signedIn.resume_key).toMatch(/^[0-9a-f]{64}$/);
        expect(anonymous.resume_key).not.toBe(signedIn.resume_key);
        // The same principal with another authorization is another run as well.
        const rotated = 'Bearer synthetic-rotated-principal';
        const resealed = sealOpaqueSecret(`redteam-principal:${workflowId}:avery`, rotated, key);
        await owner`
          update redteam_principals
          set authorization_iv = ${resealed.iv}, authorization_ciphertext = ${resealed.ciphertext},
            authorization_auth_tag = ${resealed.authTag},
            authorization_fingerprint = ${resealed.secretFingerprint}
          where id = ${principal!.id}`;
        const changed = (await templates(
          job(workflowId, { profiles: ['exposures'], principal_id: principal!.id }),
          context(scanner)
        )) as Summary;
        expect(target.seen.at(-1)?.authorization).toBe(rotated);
        expect(changed.resume_key).not.toBe(signedIn.resume_key);
        expect(changed.resume_key).not.toBe(anonymous.resume_key);
        // Without a base URL no origin is the workflow's own, so a principal cannot be used.
        await owner`update redteam_workflows set base_url = null where id = ${workflowId}`;
        await expect(
          redteamCrawl(config)(job(workflowId, { principal_id: principal!.id }), context(scanner))
        ).rejects.toThrow('a principal needs a workflow base URL');
        expect(partner.seen).toHaveLength(4);
      } finally {
        await target.close();
        await partner.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('publishes nothing and hands nothing on when the job was interrupted or lost its claim', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const pipeline = { accept_discovered: true, steps: [ACTIVE_STEP] };
        const found = line({ request: { method: 'GET', endpoint: `${target.origin}/reports` } });
        const crawled = async (workflowId: string): Promise<string[]> =>
          (
            await owner<{ review_status: string }[]>`
              select review_status from redteam_surfaces
              where workflow_id = ${workflowId} and source = 'katana'`
          ).map((row) => row.review_status);
        const queuedFor = async (workflowId: string): Promise<number> =>
          (
            await owner<{ count: number }[]>`
              select count(*)::int as count from scan_jobs
              where kind = 'redteam.active' and payload ->> 'workflow_id' = ${workflowId}`
          )[0]!.count;
        // The job is interrupted while the crawler runs. What the crawler printed until then is
        // not stored: the job loop records such a job as failed.
        const interrupted = await seed(owner, target.origin);
        const interrupt = new AbortController();
        const cut = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          interrupt.abort();
          return found;
        });
        const stopped = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: cut })(
          job(interrupted, { pipeline }),
          { db: scanner, signal: interrupt.signal, heartbeat: () => Promise.resolve() }
        )) as Summary;
        expect(stopped).toMatchObject({
          exit: 'aborted',
          halted: null,
          endpoints: 0,
          surfaces_for_review: 0,
          accepted_surfaces: 0,
          surfaces_still_pending: 0,
          next_stage: null,
        });
        expect(await crawled(interrupted)).toEqual([]);
        expect(await queuedFor(interrupted)).toBe(0);
        expect(await assessmentNotes(owner, interrupted)).toEqual([
          'The assessment ended at the crawl stage: The job was cancelled. The active stage did not run.',
        ]);
        // The job is interrupted while the first endpoint is written: that row is rolled
        // back, the rest is not written, and nothing is accepted or queued.
        const midway = await seed(owner, target.origin);
        const late = new AbortController();
        let finished = false;
        const three = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          finished = true;
          return ['/one', '/two', '/three']
            .map((path) =>
              line({ request: { method: 'GET', endpoint: `${target.origin}${path}` } })
            )
            .join('\n');
        });
        const partly = (await redteamCrawl({
          scratchDir,
          katanaBin: '/x',
          run: three,
          now: () => {
            if (finished) late.abort();
            return new Date();
          },
        })(job(midway, { pipeline }), {
          db: scanner,
          signal: late.signal,
          heartbeat: () => Promise.resolve(),
        })) as Summary;
        expect(partly).toMatchObject({
          endpoints: 3,
          surfaces_for_review: 0,
          surfaces_seen_again: 0,
          accepted_surfaces: 0,
          surfaces_still_pending: 0,
          next_stage: null,
        });
        expect(await crawled(midway)).toEqual([]);
        expect(await queuedFor(midway)).toBe(0);
        // The job is the claimed scan job of this stage, and it stays that: the chain goes on.
        const claim = async (workflowId: string): Promise<Job> => {
          const [row] = await owner<{ id: string }[]>`
            insert into scan_jobs (kind, payload, dedupe_key, max_attempts, lease_seconds)
            values ('redteam.crawl', ${owner.json({ workflow_id: workflowId })},
              ${`redteam:crawl:${workflowId}`}, 1, 1800) returning id`;
          await owner`update scan_jobs set state = 'claimed', claimed_at = now() where id = ${row!.id}`;
          return { ...job(workflowId, { pipeline }), id: row!.id };
        };
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          return found;
        });
        const owned = await seed(owner, target.origin);
        const handed = (await redteamCrawl({ scratchDir, katanaBin: '/x', run })(
          await claim(owned),
          context(scanner)
        )) as Summary;
        expect(handed).toMatchObject({
          surfaces_for_review: 1,
          accepted_surfaces: 1,
          surfaces_still_pending: 0,
          next_stage: 'active',
        });
        expect(await queuedFor(owned)).toBe(1);
        // The job lost its claim while it ran, as after an expired lease. What it found waits
        // for review, but nothing is accepted and no stage is queued in its name.
        const lost = await seed(owner, target.origin);
        const lostJob = await claim(lost);
        const expired = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          await owner`update scan_jobs set state = 'failed', finished_at = now()
            where id = ${lostJob.id}`;
          return found;
        });
        const orphaned = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: expired })(
          lostJob,
          context(scanner)
        )) as Summary;
        expect(orphaned).toMatchObject({
          halted: null,
          surfaces_for_review: 1,
          accepted_surfaces: 0,
          surfaces_still_pending: 1,
          next_stage: null,
        });
        expect(await crawled(lost)).toEqual(['pending']);
        expect(await queuedFor(lost)).toBe(0);
        expect(await assessmentNotes(owner, lost)).toEqual([
          'The assessment ended at the crawl stage: The job was cancelled. The active stage did not run.',
        ]);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('starts at a base URL below the origin root, and a crawl that reached nothing could not start', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const base = `${target.origin}/shop/`;
        const pipeline = { accept_discovered: false, steps: [ACTIVE_STEP] };
        // The scope covers the shop only, and no route is mapped yet.
        const pathScoped = async (): Promise<string> => {
          const workflowId = await seed(owner, base, {
            scopes: [{ pattern: `${target.origin}/shop/*` }, { pattern: `${target.origin}/shop/` }],
          });
          await owner`delete from redteam_surfaces where workflow_id = ${workflowId}`;
          return workflowId;
        };
        // The base URL is the first seed, then the origin root.
        const expected = [base, `${target.origin}/`];
        const seeds: string[] = [];
        const statuses: number[] = [];
        const follow = fakeTool([], async (proxyUrl, toolRun) => {
          const list = await readFile(
            toolRun.args[toolRun.args.indexOf('-list') + 1] ?? '',
            'utf8'
          );
          seeds.push(...list.split('\n').filter((entry) => entry !== ''));
          // The crawler asks for its seeds in order. The test names them itself and compares
          // the file with them below, so that no request here depends on what a file says.
          for (const url of expected) statuses.push(await throughProxy(proxyUrl, url));
          return expected
            .map((url) => line({ request: { method: 'GET', endpoint: url } }))
            .join('\n');
        });
        const workflowId = await pathScoped();
        const summary = (await redteamCrawl({ scratchDir, katanaBin: '/x', run: follow })(
          job(workflowId, { pipeline }),
          context(scanner)
        )) as Summary;
        // The seed file names exactly those two. The origin root is outside the scope and refused.
        expect(seeds).toEqual(expected);
        expect(statuses).toEqual([200, 403]);
        expect(target.seen.map((entry) => entry.path)).toEqual(['/shop/']);
        expect(summary).toMatchObject({
          forwarded: 1,
          refused: 1,
          surfaces_for_review: 1,
          next_stage: 'active',
        });
        // A crawler of which every request was refused crawled nothing. The stage did not
        // run: the job fails, the workflow says why, and the chain goes on without it.
        for (const sends of [[`${target.origin}/`, `${target.origin}/admin/x`], []]) {
          const unreached = await pathScoped();
          const blind = fakeTool([], async (proxyUrl) => {
            for (const url of sends) await throughProxy(proxyUrl, url);
            return line({ request: { method: 'GET', endpoint: `${target.origin}/shop/never` } });
          });
          await expect(
            redteamCrawl({ scratchDir, katanaBin: '/x', run: blind })(
              job(unreached, { pipeline }),
              context(scanner)
            )
          ).rejects.toThrow('no request of the crawler reached the target');
          const [note] = await laneEvidence(owner, unreached);
          expect(note?.summary).toBe(
            'Crawl with katana could not start: no request of the crawler reached the target.'
          );
          // The note keeps what the run counted, so the refusals say why nothing was reached.
          expect(note?.response_meta).toMatchObject({
            started: false,
            forwarded: 0,
            refused: sends.length,
            refusal_reasons:
              sends.length === 0 ? {} : { 'The target is outside the engagement scope.': 2 },
          });
          expect(await assessmentNotes(owner, unreached)).toEqual([
            'The crawl stage could not start. The assessment continues with the active stage.',
          ]);
          const [stored] = await owner<{ count: number }[]>`
            select count(*)::int as count from redteam_surfaces where workflow_id = ${unreached}`;
          expect(stored?.count).toBe(0);
        }
        expect(target.seen.map((entry) => entry.path)).toEqual(['/shop/']);
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('hands a surface that an earlier crawl left waiting to the assessment that sees it again', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const scratchDir = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/`);
          return [
            line({
              request: { method: 'GET', endpoint: `${target.origin}/reports/summary?year=2026` },
            }),
            line({ request: { method: 'GET', endpoint: `${target.origin}/contact` } }),
            // A path that is too long to be a surface is counted and left out, not cut.
            line({ request: { method: 'GET', endpoint: `${target.origin}/${'p'.repeat(2000)}` } }),
            line({ request: { method: 'GET', endpoint: `${target.origin}/${'q'.repeat(9000)}` } }),
          ].join('\n');
        });
        const handler = redteamCrawl({ scratchDir, katanaBin: '/opt/fake/katana', run });
        const statuses = async (): Promise<string[]> =>
          (
            await owner<{ review_status: string }[]>`
              select review_status from redteam_surfaces
              where workflow_id = ${workflowId} and source = 'katana' order by location`
          ).map((row) => row.review_status);
        // A crawl on its own stores what it finds for review.
        const first = (await handler(job(workflowId), context(scanner))) as Summary;
        expect(first).toMatchObject({
          endpoints: 4,
          endpoints_not_storable: 2,
          surfaces_for_review: 2,
          surfaces_seen_again: 0,
          accepted_surfaces: 0,
          surfaces_still_pending: 2,
        });
        expect(await statuses()).toEqual(['pending', 'pending']);
        const [long] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_surfaces
          where workflow_id = ${workflowId}
            and (location like '/ppp%' or location like '/qqq%')`;
        expect(long?.count).toBe(0);
        // The same crawl again finds nothing new, and says that two surfaces still wait.
        const second = (await handler(
          job(workflowId, { pipeline: { accept_discovered: false, steps: [ACTIVE_STEP] } }),
          context(scanner)
        )) as Summary;
        expect(second).toMatchObject({
          surfaces_for_review: 0,
          surfaces_seen_again: 2,
          accepted_surfaces: 0,
          surfaces_still_pending: 2,
          next_stage: 'active',
        });
        await owner`delete from scan_jobs where kind = 'redteam.active'`;
        // An assessment that accepts discoveries accepts what it sees again, not only what it
        // stores itself. Otherwise the stages after it would never test those routes.
        const third = (await handler(
          job(workflowId, { pipeline: { accept_discovered: true, steps: [ACTIVE_STEP] } }),
          context(scanner)
        )) as Summary;
        expect(third).toMatchObject({
          surfaces_for_review: 0,
          surfaces_seen_again: 2,
          accepted_surfaces: 2,
          surfaces_still_pending: 0,
          next_stage: 'active',
        });
        expect(await statuses()).toEqual(['accepted', 'accepted']);
        expect((await laneEvidence(owner, workflowId)).map((entry) => entry.summary)).toEqual([
          'Crawl with katana: 1 requests, 4 endpoints seen, 2 new surfaces stored for review. 2 discovered surfaces still wait for review.',
          'Crawl with katana: 1 requests, 4 endpoints seen, 0 new surfaces stored for review. 2 discovered surfaces still wait for review.',
          'Crawl with katana: 1 requests, 4 endpoints seen, 0 new surfaces stored for review.',
        ]);
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The crawl stage accepted 2 discovered surfaces, as the assessment asked.',
        ]);
        // An accepted surface is mapped: a later crawl does not count it as a discovery.
        await owner`delete from scan_jobs where kind = 'redteam.active'`;
        const fourth = (await handler(job(workflowId), context(scanner))) as Summary;
        expect(fourth).toMatchObject({
          surfaces_for_review: 0,
          surfaces_seen_again: 0,
          surfaces_still_pending: 0,
        });
      } finally {
        await target.close();
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));
});

describe('red-team template lane', () => {
  async function snapshot(root: string, profiles: readonly string[]): Promise<RedteamToolConfig> {
    for (const profile of profiles) await mkdir(join(root, profile), { recursive: true });
    return {
      scratchDir: join(root, 'scratch'),
      nucleiBin: '/opt/fake/nuclei',
      templatesRoot: root,
    };
  }

  it('stores in-scope matches as candidates and ignores what never reached the target', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration', 'dast']);
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          if (toolRun.args.includes('-dast')) {
            await throughProxy(proxyUrl, `${target.origin}/search?q=ledgerMARK`);
            return line({
              'template-id': 'reflection',
              info: { name: 'Reflected value', severity: 'medium', tags: ['dast'] },
              'matched-at': `${target.origin}/search?q=ledgerMARK`,
              'matcher-status': true,
              fuzzing_parameter: 'q',
            });
          }
          if (!toolRun.args.some((value) => value.endsWith('/http/exposures'))) return '';
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          await throughProxy(proxyUrl, `${target.origin}/admin/console`);
          await throughProxy(proxyUrl, `${target.origin}/server-status`);
          return [
            line({
              'template-id': 'git-config',
              info: {
                name: 'Git Configuration - Detect',
                severity: 'medium',
                tags: ['exposure', 'git'],
                description: 'Git configuration was detected.',
              },
              'matched-at': `${target.origin}/.git/config`,
              'matcher-status': true,
            }),
            // The proxy refused this request; the tool saw the proxy's 403, not the target.
            line({
              'template-id': 'admin-panel',
              info: { name: 'Admin console exposed', severity: 'high' },
              'matched-at': `${target.origin}/admin/console`,
            }),
            line({
              'template-id': 'tech-detect',
              info: { name: 'Technology', severity: 'info' },
              'matched-at': `${target.origin}/server-status`,
            }),
            line({
              'template-id': 'elsewhere',
              info: { name: 'Third party', severity: 'critical' },
              'matched-at': 'https://elsewhere.example.test/x',
            }),
          ].join('\n');
        });
        const input = { profiles: ['exposures', 'misconfiguration', 'dast'] };
        const handler = redteamTemplates({ ...config, run });
        const summary = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(summary).toMatchObject({
          tool: 'nuclei',
          exits: ['http/exposures: exited 0', 'http/misconfiguration: exited 0', 'dast: exited 0'],
          halted: null,
          stopped: null,
          // The misconfiguration group sent nothing, so it is not covered; it is not a failure.
          completed_groups: ['http/exposures', 'dast'],
          skipped_groups: ['http/misconfiguration'],
          remaining_groups: 0,
          matches: 5,
          candidates_created: 2,
          candidates_existing: 0,
          informational_matches: 1,
          out_of_scope_matches: 1,
          unanswered_matches: 1,
          requests: 3,
        });
        expect(target.seen.map((entry) => entry.path)).toEqual([
          '/.git/config',
          '/server-status',
          '/search',
        ]);
        const candidates = await owner<
          {
            title: string;
            severity: string;
            confidence: string;
            review_status: string;
            check_id: string | null;
            finding_id: string | null;
            surface: string | null;
            reproduction: string;
          }[]
        >`select f.title, f.severity, f.confidence, f.review_status, f.check_id, f.finding_id,
            s.location as surface, f.reproduction
          from redteam_findings f left join redteam_surfaces s on s.id = f.surface_id
          where f.workflow_id = ${workflowId} order by f.title`;
        expect(
          candidates.map((entry) => ({
            title: entry.title,
            severity: entry.severity,
            confidence: entry.confidence,
            review_status: entry.review_status,
            check_id: entry.check_id,
            finding_id: entry.finding_id,
            surface: entry.surface,
          }))
        ).toEqual([
          {
            title: `Git Configuration - Detect at ${target.origin}/.git/config`,
            severity: 'medium',
            confidence: 'likely',
            review_status: 'pending',
            check_id: null,
            finding_id: null,
            surface: null,
          },
          {
            title: `Reflected value at ${target.origin}/search (parameter q)`,
            severity: 'medium',
            confidence: 'likely',
            review_status: 'pending',
            check_id: null,
            finding_id: null,
            surface: '/search',
          },
        ]);
        expect(candidates[1]?.reproduction).toContain('Fuzzed parameter: q.');
        expect(candidates[1]?.reproduction).not.toContain('MARK');
        const [filed] = await owner<
          { count: number }[]
        >`select count(*)::int as count from findings`;
        expect(filed?.count).toBe(0);
        // Classic templates get origins, fuzzing gets parameterised URLs, the token stays off argv.
        expect(recorded).toHaveLength(3);
        for (const entry of recorded) {
          expect(entry.args.join(' ')).not.toContain('panoptes:');
          expect(entry.args[entry.args.indexOf('-pt') + 1]).toBe('http');
        }
        expect(recorded[0]?.args).not.toContain('-dast');
        expect(recorded[2]?.args).toContain('-dast');
        // A second run reports the same matches without duplicating a candidate.
        const again = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(again).toMatchObject({ candidates_created: 0, candidates_existing: 2 });
        expect(await readdir(join(root, 'scratch'))).toEqual([]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('holds the request budget and sends writes only with the opt-in', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/default-logins', 'http/cves']);
        const statuses: number[] = [];
        const run = fakeTool([], async (proxyUrl) => {
          statuses.length = 0;
          for (let index = 0; index < 14; index += 1)
            statuses.push(
              await throughProxy(
                proxyUrl,
                `${target.origin}/p${index}`,
                index === 0 ? 'POST' : 'GET'
              )
            );
          return '';
        });
        const limited = (await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['cves'], max_requests: 10 }),
          context(scanner)
        )) as Summary;
        expect(statuses.filter((status) => status === 200)).toHaveLength(10);
        expect(statuses[0]).toBe(403);
        expect(limited.requests).toBe(10);
        expect(limited.refusal_reasons).toEqual({
          'Write methods need the include_mutating option.': 1,
          'The request budget of this run is used up.': 3,
        });
        expect(target.seen.filter((entry) => entry.method === 'POST')).toEqual([]);
        await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['default-logins'], include_mutating: true }),
          context(scanner)
        );
        expect(statuses[0]).toBe(200);
        expect(target.seen.filter((entry) => entry.method === 'POST')).toHaveLength(1);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('covers a large profile group by group and resumes where the last run stopped', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, [
          'http/cves/2024',
          'http/cves/2025',
          'http/cves/2026',
          'http/cves/not a year',
        ]);
        const groupOf = (run: { readonly args: readonly string[] }): string =>
          run.args[run.args.indexOf('-t') + 1]?.split('/http/')[1] ?? '';
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          for (let index = 0; index < 6; index += 1)
            await throughProxy(proxyUrl, `${target.origin}/${groupOf(toolRun)}/${index}`);
          return '';
        });
        const handler = redteamTemplates({ ...config, run });
        const input = { profiles: ['cves'], max_requests: 10 };
        // Newest first. The budget ends inside the second group, so only the first is covered.
        const first = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(recorded.map(groupOf)).toEqual(['cves/2026', 'cves/2025']);
        expect(first).toMatchObject({
          stopped: 'The request budget of this run is used up.',
          completed_groups: ['http/cves/2026'],
          remaining_groups: 2,
          resumed_groups: 0,
          requests: 10,
        });
        recorded.length = 0;
        const second = (await handler(
          job(workflowId, { ...input, max_requests: 100 }),
          context(scanner)
        )) as Summary;
        expect(recorded.map(groupOf)).toEqual(['cves/2025', 'cves/2024']);
        expect(second).toMatchObject({
          stopped: null,
          completed_groups: ['http/cves/2026', 'http/cves/2025', 'http/cves/2024'],
          remaining_groups: 0,
          resumed_groups: 1,
        });
        // A finished profile starts from the beginning again.
        recorded.length = 0;
        await handler(job(workflowId, { ...input, max_requests: 100 }), context(scanner));
        expect(recorded.map(groupOf)).toEqual(['cves/2026', 'cves/2025', 'cves/2024']);
        // No time left: nothing is started and nothing is reported as covered.
        recorded.length = 0;
        const late = (await redteamTemplates({ ...config, run, templatesTimeoutMs: 1 })(
          job(workflowId, { ...input, max_requests: 100 }),
          context(scanner)
        )) as Summary;
        expect(recorded).toEqual([]);
        expect(late).toMatchObject({
          stopped: 'The run reached its time limit.',
          completed_groups: [],
          remaining_groups: 3,
        });
        const summaries = await owner<{ summary: string }[]>`
          select summary from redteam_evidence where workflow_id = ${workflowId} order by created_at`;
        expect(summaries[0]?.summary).toContain('1 of 3 template groups covered.');
        expect(summaries[1]?.summary).toContain('3 of 3 template groups covered.');
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('does not repeat what the native checks proved and flags what they resisted', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['dast']);
        const [surface] = await owner<{ id: string }[]>`
          select id from redteam_surfaces where workflow_id = ${workflowId} and location = '/search'`;
        // A second surface with two query parameters.
        const [reports] = await owner<{ id: string }[]>`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${workflowId}, ${`tool-${randomUUID()}`}, 'route', '/reports', 'GET', 'anyone',
            ${owner.json([
              { name: 'from', in: 'query' },
              { name: 'to', in: 'query' },
            ])}, 'test') returning id`;
        const check = async (
          checkClass: string,
          status: string,
          note: string,
          surfaceId = surface!.id
        ): Promise<string> =>
          (
            await owner<{ id: string }[]>`
              insert into redteam_checks
                (workflow_id, surface_id, check_class, risk_score, priority, rationale, status, note,
                 required_principals, auto_probe)
              values (${workflowId}, ${surfaceId}, ${checkClass}, 50, 'medium', 'test', ${status},
                ${note}, 'none', 'none') returning id`
          )[0]!.id;
        const proven = await check('xss', 'todo', 'Active check candidate pending human review');
        await check('sqli', 'pass', 'Resisted panoptes-active-v1. 4 of 4 cases ran.');
        // A class that the native check ran and could not decide, as for a page that shows
        // the signal without any payload.
        await check(
          'ssti',
          'todo',
          'Active check needs review. 3 of 4 cases ran. First open case: the benign answer shows the signal.'
        );
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${proven}, ${surface!.id},
            'Reflected HTML injection in GET /search (query parameter q)', 'medium',
            'likely', 'native', 'native', 'native', 'pending')`;
        const provenReports = await check(
          'xss',
          'todo',
          'Active check candidate pending human review',
          reports!.id
        );
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${provenReports}, ${reports!.id},
            'Reflected HTML injection in GET /reports (query parameter from)', 'medium',
            'likely', 'native', 'native', 'native', 'pending')`;
        // A class that the native check left open because the page shows the signal of the
        // class without any payload. The note of the check says so in fixed words.
        const shows = 'The benign answer shows the signal of this class without any payload.';
        await check(
          'path-traversal',
          'todo',
          `Active check needs review. 0 of 2 cases decided. First open case: The baseline response already contains the file signature. ${shows}`
        );
        // The same class left open on another surface for another reason. An earlier run had
        // found the signal there, and its evidence is still stored, but the note is the word
        // of the run that produced the check's current state.
        const stale = await check(
          'sqli',
          'todo',
          'Active check needs review. 2 of 4 cases decided. First open case: An unbalanced quote caused a server error and a balanced quote did not, without database error text.',
          reports!.id
        );
        await owner`
          insert into redteam_evidence
            (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256)
          values (${workflowId}, ${stale}, 'probe', 'Active check: inconclusive.',
            ${owner.json({ catalog: 'panoptes-active-v1' })},
            ${owner.json({
              verdict: 'inconclusive',
              reason: 'The baseline response already shows database error text.',
            })}, ${'0'.repeat(64)})`;
        // The sweep of sensitive paths proved an exposed file; a rejected proof counts for nothing.
        for (const [path, status] of [
          ['/.env', 'pending'],
          ['/.git/config', 'rejected'],
        ] as const)
          await owner`
            insert into redteam_findings
              (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
               remediation, review_status)
            values (${workflowId}, null, null, ${`Environment file exposed at GET ${path}`}, 'high',
              'confirmed', 'Catalog panoptes-active-v1, technique exposure-file (env).', 'native',
              'native', ${status})`;
        // A surface with a path parameter and a query parameter of one name. The native check
        // proved the class for the path parameter.
        const [items] = await owner<{ id: string }[]>`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${workflowId}, ${`tool-${randomUUID()}`}, 'route', '/items/{id}', 'GET', 'anyone',
            ${owner.json([
              { name: 'id', in: 'path' },
              { name: 'id', in: 'query' },
            ])}, 'test') returning id`;
        const provenItems = await check(
          'xss',
          'todo',
          'Active check candidate pending human review',
          items!.id
        );
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${provenItems}, ${items!.id},
            'Reflected HTML injection in GET /items/{id} (path parameter id)', 'medium',
            'likely', 'native', 'native', 'native', 'pending')`;
        // A page that shows database error text anyway, on the surface with the path parameter.
        await check(
          'sqli',
          'todo',
          `Active check needs review. 0 of 4 cases decided. First open case: The baseline response already shows database error text. ${shows}`,
          items!.id
        );
        // A fuzzing match as nuclei 3.11.1 writes it: the method and the changed part of the
        // request always, the parameter unless every parameter of that part was changed.
        const match = (
          id: string,
          tags: string[],
          at = '/search?q=x',
          parameter = 'q',
          position: string | null = 'query'
        ) =>
          line({
            'template-id': id,
            info: { name: `Template ${id}`, severity: 'high', tags },
            'matched-at': `${target.origin}${at}`,
            ...(tags.includes('dast')
              ? {
                  is_fuzzing_result: true,
                  fuzzing_method: 'GET',
                  ...(position === null ? {} : { fuzzing_position: position }),
                  ...(at.includes('?') ? { fuzzing_parameter: parameter } : {}),
                }
              : {}),
          });
        const run = fakeTool([], async (proxyUrl) => {
          for (const at of [
            '/search?q=x',
            '/search?lang=x',
            '/search?qq=x',
            '/search',
            '/reports',
            '/reports?from=x',
            '/items/7?id=x',
            '/.env',
            '/.git/config',
          ])
            await throughProxy(proxyUrl, `${target.origin}${at}`);
          return [
            match('reflected-xss', ['dast', 'xss']),
            // The same class on the same surface, but not the input that the native check
            // proved: another parameter, and a name that only ends alike.
            match('reflected-xss', ['dast', 'xss'], '/search?lang=x', 'lang'),
            match('reflected-xss', ['dast', 'xss'], '/search?qq=x', 'qq'),
            // The same name in another place: the proof is for the path parameter `id`, the
            // match for the query parameter `id`.
            match('reflected-xss', ['dast', 'xss'], '/items/7?id=x', 'id'),
            // The proven parameter by name, but the tool does not place it in the query: no
            // place at all, and another part of the request.
            match('xss-unplaced', ['dast', 'xss'], '/search?q=x', 'q', null),
            match('xss-body', ['dast', 'xss'], '/search?q=x', 'q', 'body'),
            // A fuzzing match that names no input. On a surface with one query parameter it
            // is about that parameter. On a surface with two it could be about either.
            match('dom-xss', ['dast', 'xss'], '/search'),
            match('dom-xss', ['dast', 'xss'], '/reports'),
            // A match on a page that shows the signal of its class without any payload.
            match('lfi-linux', ['dast', 'lfi'], '/search'),
            // On such a page an error-based template reads the signal that is there anyway.
            // A template that times its answer relies on something else and is kept.
            match('error-sqli', ['dast', 'sqli', 'error'], '/items/7?id=x', 'id'),
            match('time-sqli', ['dast', 'sqli', 'blind'], '/items/7?id=x', 'id'),
            // Where only an earlier run had found the signal, the match is kept as well.
            match('error-sqli', ['dast', 'sqli', 'error'], '/reports?from=x', 'from'),
            match('error-sqli', ['dast', 'sqli']),
            match('ssti-arith', ['dast', 'ssti']),
            match('crlf', ['dast', 'crlf']),
            match('laravel-env', ['exposure'], '/.env'),
            match('git-config', ['exposure'], '/.git/config'),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['dast'] }),
          context(scanner)
        )) as Summary;
        expect(summary).toMatchObject({
          matches: 17,
          corroborated_matches: 3,
          baseline_signal_matches: 2,
          candidates_created: 12,
        });
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings
          where workflow_id = ${workflowId} and check_id is null
            and reproduction like 'Nuclei template %' order by title`;
        expect(stored.map((entry) => entry.title)).toEqual([
          `Template crlf at ${target.origin}/search (parameter q)`,
          `Template dom-xss at ${target.origin}/reports`,
          `Template error-sqli at ${target.origin}/reports (parameter from)`,
          `Template error-sqli at ${target.origin}/search (parameter q)`,
          `Template git-config at ${target.origin}/.git/config`,
          `Template reflected-xss at ${target.origin}/items/7 (parameter id)`,
          `Template reflected-xss at ${target.origin}/search (parameter lang)`,
          `Template reflected-xss at ${target.origin}/search (parameter qq)`,
          `Template ssti-arith at ${target.origin}/search (parameter q)`,
          `Template time-sqli at ${target.origin}/items/7 (parameter id)`,
          `Template xss-body at ${target.origin}/search (parameter q)`,
          `Template xss-unplaced at ${target.origin}/search (parameter q)`,
        ]);
        const other =
          'The native check proved this class on this surface for another input. Verify whether this is the same weakness.';
        expect(stored.map((entry) => entry.reproduction.includes(other))).toEqual([
          false,
          false,
          false,
          false,
          false,
          true,
          true,
          true,
          false,
          false,
          false,
          false,
        ]);
        // A match that the tool does not place in the query is not proven by a name alone.
        const unplaced =
          'The native check proved this class on this surface, and the tool did not report the input of this match as a query parameter. Verify whether this is the same weakness.';
        expect(stored.map((entry) => entry.reproduction.includes(unplaced))).toEqual([
          false,
          false,
          false,
          false,
          false,
          false,
          false,
          false,
          false,
          false,
          true,
          true,
        ]);
        expect(stored[5]?.reproduction).toContain('Fuzzed part of the request: query.');
        expect(stored[10]?.reproduction).toContain('Fuzzed part of the request: body.');
        expect(stored[11]?.reproduction).not.toContain('Fuzzed part of the request');
        expect(stored[1]?.reproduction).toContain(
          'The native check proved this class on this surface, and the template names no input.'
        );
        // The run says why a match was left out, and the open native check stays open.
        const [runNote] = await owner<{ summary: string }[]>`
          select summary from redteam_evidence
          where workflow_id = ${workflowId} and summary like 'Template run with nuclei%'`;
        expect(runNote?.summary).toContain(
          '2 matches were not stored: the native check found that the page shows the same signal without any payload'
        );
        expect(stored[0]?.reproduction).not.toContain('Caution:');
        expect(stored[3]?.reproduction).toContain(
          'Caution: the native active check for this class on this surface resisted'
        );
        const undecided =
          'Caution: the native active check for this class on this surface could not decide';
        expect(stored[8]?.reproduction).toContain(undecided);
        expect(stored[8]?.reproduction).not.toContain('resisted');
        // Kept with the caution: the match where only an earlier run had found the signal,
        // and the match of a template that does not rely on that signal.
        expect(stored[2]?.reproduction).toContain(undecided);
        expect(stored[9]?.reproduction).toContain(undecided);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('never runs a profile or reports a class that the engagement rules forbid', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/cves/2026', 'dast']);
        await owner`update redteam_workflows set forbidden_classes = array['exposure', 'sqli']
          where id = ${workflowId}`;
        const statuses: number[] = [];
        let changeRules = true;
        const run = fakeTool(recorded, async (proxyUrl) => {
          statuses.push(await throughProxy(proxyUrl, `${target.origin}/search?q=x`));
          if (changeRules) {
            // The rules change while the tool is busy with arguments from the old rules.
            await owner`update redteam_workflows
              set forbidden_classes = array['exposure', 'sqli', 'known-vulns'] where id = ${workflowId}`;
            statuses.push(
              await throughProxy(proxyUrl, `${target.origin}/search?q=y`).catch(() => 0)
            );
          }
          return [
            line({
              'template-id': 'mislabelled-sqli',
              info: {
                name: 'Error based SQL Injection',
                severity: 'critical',
                tags: ['dast', 'sqli'],
              },
              'matched-at': `${target.origin}/search?q=x`,
            }),
            line({
              'template-id': 'reflection',
              info: { name: 'Reflected value', severity: 'medium', tags: ['dast', 'crlf'] },
              'matched-at': `${target.origin}/search?q=x`,
            }),
          ].join('\n');
        });
        const handler = redteamTemplates({ ...config, run });
        const input = { profiles: ['exposures', 'dast', 'cves'] };
        const interrupted = (await handler(job(workflowId, input), context(scanner))) as Summary;
        // The exposure profile never started. The fuzzing tool was ended by its next request
        // after the change, and nothing it had found under the old rules was stored.
        expect(recorded).toHaveLength(1);
        expect(recorded[0]?.args).toContain('-dast');
        const etags = recorded[0]?.args[(recorded[0]?.args.indexOf('-etags') ?? 0) + 1] ?? '';
        expect(etags.split(',')).toEqual(expect.arrayContaining(['sqli', 'exposure', 'misconfig']));
        expect(etags.split(',')).not.toContain('cve');
        expect(statuses[0]).toBe(200);
        expect(statuses[1]).not.toBe(200);
        expect(target.seen.map((entry) => entry.path)).toEqual(['/search']);
        expect(interrupted).toMatchObject({
          halted: 'The engagement rules changed during the run.',
          excluded_groups: ['http/exposures'],
          completed_groups: [],
          candidates_created: 0,
        });
        const [none] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`;
        expect(none?.count).toBe(0);
        // The next run starts with the new rules: two profiles are excluded as a whole and the
        // match of a forbidden class is dropped even though the tool reported it.
        recorded.length = 0;
        changeRules = false;
        const summary = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(recorded).toHaveLength(1);
        const second = recorded[0]?.args[(recorded[0]?.args.indexOf('-etags') ?? 0) + 1] ?? '';
        expect(second.split(',')).toEqual(expect.arrayContaining(['sqli', 'cve', 'exposure']));
        expect(summary).toMatchObject({
          exits: [
            'http/exposures: excluded by the engagement rules',
            'dast: exited 0',
            'http/cves/2026: excluded by the engagement rules',
          ],
          halted: null,
          excluded_groups: ['http/exposures', 'http/cves/2026'],
          completed_groups: ['dast'],
          remaining_groups: 0,
          excluded_matches: 1,
          candidates_created: 1,
        });
        const titles = await owner<{ title: string }[]>`
          select title from redteam_findings where workflow_id = ${workflowId}`;
        expect(titles).toEqual([{ title: `Reflected value at ${target.origin}/search` }]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('refuses to run without the binary, the snapshot or the selected profile', () =>
    withScannerTestDb(async (scanner, owner) => {
      const root = await scratch();
      try {
        const workflowId = await seed(owner, 'http://127.0.0.1:9');
        const config = await snapshot(root, ['http/exposures']);
        const run = fakeTool([], () => Promise.resolve(''));
        await expect(
          redteamTemplates({ scratchDir: config.scratchDir, templatesRoot: root })(
            job(workflowId),
            context(scanner)
          )
        ).rejects.toThrow('the nuclei binary is not configured for this scanner');
        await expect(
          redteamTemplates({ ...config, templatesRoot: join(root, 'absent'), run })(
            job(workflowId),
            context(scanner)
          )
        ).rejects.toThrow('the template snapshot is not installed in this scanner');
        await expect(
          redteamTemplates({ ...config, run })(
            job(workflowId, { profiles: ['cves'] }),
            context(scanner)
          )
        ).rejects.toThrow('a selected template profile is not part of the installed snapshot');
        await owner`update redteam_workflows set execution_mode = 'hybrid' where id = ${workflowId}`;
        expect(
          await redteamTemplates({ ...config, run })(
            job(workflowId, { profiles: ['exposures'] }),
            context(scanner)
          )
        ).toEqual({ skipped: 1, reason: 'not_offensive' });
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    }));

  /** The template group a fake tool run was started for, as the snapshot names it. */
  const groupOf = (run: { readonly args: readonly string[] }): string => {
    const directory = run.args[run.args.indexOf('-t') + 1] ?? '';
    return directory.endsWith('/dast') ? 'dast' : `http/${directory.split('/http/')[1] ?? ''}`;
  };
  const template = (id: string, at: string, extra: Record<string, unknown> = {}): string =>
    line({
      'template-id': id,
      info: { name: `Template ${id}`, severity: 'high', ...((extra.info as object) ?? {}) },
      'matched-at': at,
      ...Object.fromEntries(Object.entries(extra).filter(([name]) => name !== 'info')),
    });
  const titles = async (owner: Sql, workflowId: string): Promise<string[]> =>
    (
      await owner<{ title: string }[]>`
        select title from redteam_findings where workflow_id = ${workflowId} order by title`
    ).map((row) => row.title);

  it('stores a match only when its own request is on record as forwarded', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures']);
        const statuses: Record<string, number> = {};
        const run = fakeTool([], async (proxyUrl) => {
          for (const [name, at, method] of [
            // One template posts to the start page and is refused; another one reads it.
            ['write', '/', 'POST'],
            ['read', '/', 'GET'],
            ['exact', '/a?x=1', 'GET'],
            ['override', '/a?x=2&_method=DELETE', 'GET'],
            ['clean', '/b?y=1', 'GET'],
            ['excluded', '/admin/x', 'GET'],
            ['refused-only', '/c?_method=PUT', 'GET'],
            ['first-payload', '/d?q=1&_method=x', 'GET'],
            ['second-payload', '/d?q=2', 'GET'],
          ] as const)
            statuses[name] = await throughProxy(proxyUrl, `${target.origin}${at}`, method);
          const curl = (method: string): Record<string, unknown> => ({
            'curl-command': `curl -X '${method}' -d '' -H 'Accept: */*' '${target.origin}/'`,
          });
          return [
            // The start page was read by a GET and refused to a POST. A match that names its
            // method is told apart; one that names none may be on either answer.
            template('start-page', `${target.origin}/`, curl('GET')),
            template('start-page-no-method', `${target.origin}/`),
            template('start-page-post', `${target.origin}/`, curl('POST')),
            template('exact', `${target.origin}/a?x=1`),
            // The tool names a URL that is not on record; the path decides.
            template('beside-refusal', `${target.origin}/a?x=3`),
            template('other-spelling', `${target.origin}/b?y=%31`),
            template('excluded', `${target.origin}/admin/x`),
            // The tool read the proxy's own answer here.
            template('proxy-answer', `${target.origin}/c?_method=PUT`),
            template('path-never-forwarded', `${target.origin}/c`),
            template('never-requested', `${target.origin}/never`),
            // One match with two payloads: the first was refused, the second forwarded.
            template('payloads', `${target.origin}/d?q=1&_method=x`, { fuzzing_parameter: 'q' }),
            template('payloads', `${target.origin}/d?q=2`, { fuzzing_parameter: 'q' }),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(statuses).toEqual({
          write: 403,
          read: 200,
          exact: 200,
          override: 403,
          clean: 200,
          excluded: 403,
          'refused-only': 403,
          'first-payload': 403,
          'second-payload': 200,
        });
        expect(summary).toMatchObject({
          stopped: null,
          completed_groups: ['http/exposures'],
          matches: 11,
          candidates_created: 4,
          // Five are not on record as forwarded, one of them by the method that it names.
          unanswered_matches: 5,
          // One is on a request that was forwarded once and refused once. One names a URL that
          // is not on record, at a path where a request was forwarded and another was refused:
          // the path does not tell the two apart.
          ambiguous_matches: 2,
          out_of_scope_matches: 0,
        });
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings
          where workflow_id = ${workflowId} order by title`;
        // The match beside a refusal at its path is not among them. The start page match is
        // certain: its own GET was forwarded and never refused.
        expect(stored.map((entry) => entry.title)).toEqual([
          `Template exact at ${target.origin}/a`,
          `Template other-spelling at ${target.origin}/b`,
          `Template payloads at ${target.origin}/d (parameter q)`,
          `Template start-page at ${target.origin}/`,
        ]);
        expect(stored.some((entry) => entry.reproduction.includes('was refused'))).toBe(false);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('tells a request that the proxy refused from one that the tool cut off itself', () =>
    withScannerTestDb(async (scanner, owner) => {
      const seen: Target['seen'] = [];
      let held = 0;
      let dropped = false;
      // The first request for the slow page gets no answer of the target.
      const target = await listen(
        createServer((request, response) => {
          const path = (request.url ?? '/').split('?')[0] ?? '/';
          seen.push({ method: request.method ?? '', path, authorization: undefined });
          request.resume();
          if (path === '/slow' && held === 0) {
            held += 1;
            response.on('close', () => {
              dropped = true;
            });
            return;
          }
          response.writeHead(200, { 'content-type': 'text/plain' });
          response.end('ok');
        }),
        'http',
        seen
      );
      const root = await scratch();
      try {
        const origin = `http://localhost:${target.port}`;
        const workflowId = await seed(owner, origin, {
          scopes: [{ pattern: `localhost:${target.port}` }],
        });
        const config = await snapshot(root, ['http/exposures']);
        // The name resolves to the loopback target, except for one request.
        let failNext = false;
        const resolve = (): Promise<LookupAddress[]> => {
          if (failNext) {
            failNext = false;
            return Promise.reject(new Error('synthetic DNS failure'));
          }
          return Promise.resolve([{ address: '127.0.0.1', family: 4 }]);
        };
        const until = async (done: () => boolean): Promise<void> => {
          while (!done()) await new Promise((wake) => setTimeout(wake, 10));
        };
        const statuses: number[] = [];
        const run = fakeTool([], async (proxyUrl) => {
          const proxy = new URL(proxyUrl);
          const credential = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64');
          // The tool asks for the slow page and gives up before any answer, as nuclei does
          // after its own time limit. The proxy then drops the exchange without a reply.
          const socket = net.connect(Number(proxy.port), proxy.hostname);
          await once(socket, 'connect');
          socket.write(
            `GET ${origin}/slow HTTP/1.1\r\nhost: localhost:${target.port}\r\n` +
              `proxy-authorization: Basic ${credential}\r\n\r\n`
          );
          await until(() => held > 0);
          socket.destroy();
          await until(() => dropped);
          // The retry is answered.
          statuses.push(await throughProxy(proxyUrl, `${origin}/slow`));
          // Another page is refused once, with the proxy's own answer, and then forwarded.
          failNext = true;
          statuses.push(await throughProxy(proxyUrl, `${origin}/page`));
          statuses.push(await throughProxy(proxyUrl, `${origin}/page`));
          const get = { 'curl-command': `curl -X 'GET' -d '' -H 'Accept: */*' '${origin}/'` };
          return [
            template('cut-off', `${origin}/slow`, get),
            template('refused-once', `${origin}/page`, get),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run, resolve })(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(statuses).toEqual([200, 403, 200]);
        expect(summary).toMatchObject({
          forwarded: 2,
          refused: 1,
          failed: 1,
          matches: 2,
          // The tool read no answer of the proxy for the slow page, so its match is on the
          // target's answer. For the other page it read one of each, by the same method.
          candidates_created: 1,
          ambiguous_matches: 1,
          unanswered_matches: 0,
        });
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings where workflow_id = ${workflowId}`;
        expect(stored.map((entry) => entry.title)).toEqual([`Template cut-off at ${origin}/slow`]);
        expect(stored[0]?.reproduction).not.toContain('refused');
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('stops the tool at the first budget refusal and keeps what it found inside the budget', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        const statuses: number[] = [];
        let stoppedAt = -1;
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          // Ten requests fit. The tool then asks for two of the same paths again.
          for (const index of [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 9]) {
            statuses.push(await throughProxy(proxyUrl, `${target.origin}/p${index}`));
            if (toolRun.signal.aborted && stoppedAt === -1) stoppedAt = statuses.length;
          }
          return [
            template('first', `${target.origin}/p0`),
            template('last', `${target.origin}/p9`),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, {
            profiles: ['exposures', 'misconfiguration'],
            max_requests: 10,
            pipeline: { accept_discovered: false, steps: [] },
          }),
          context(scanner)
        )) as Summary;
        expect(statuses).toEqual([...new Array<number>(10).fill(200), 403, 403]);
        // The first refusal stopped the tool, so the second group was not started.
        expect(stoppedAt).toBe(11);
        expect(recorded).toHaveLength(1);
        expect(summary).toMatchObject({
          exits: ['http/exposures: aborted'],
          halted: null,
          stopped: BUDGET_USED,
          completed_groups: [],
          remaining_groups: 2,
          requests: 10,
          // The refused repeats do not take away what the same paths answered before: the tool
          // was stopped before it could read a refusal at the budget.
          matches: 2,
          candidates_created: 2,
          unanswered_matches: 0,
          ambiguous_matches: 0,
          // The group had the whole budget to itself and still did not finish.
          unfit_groups: ['http/exposures'],
          limit_note:
            'The template group http/exposures did not fit the limits of one run. Raise max_requests or the workflow request rate.',
        });
        expect(summary.refusal_reasons).toEqual({ [BUDGET_USED]: 2 });
        const kept = await owner<{ reproduction: string }[]>`
          select reproduction from redteam_findings where workflow_id = ${workflowId}`;
        expect(kept.map((entry) => entry.reproduction.includes('refused by the proxy'))).toEqual([
          false,
          false,
        ]);
        // A used-up budget is not an ended run: the chain goes on.
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The assessment finished with the templates stage.',
        ]);
        const [evidence] = await laneEvidence(owner, workflowId);
        expect(evidence?.summary).toBe(
          `Template run with nuclei (exposures, misconfiguration): 10 requests, 2 matches, 2 new candidates for review, 0 of 2 template groups covered. ${BUDGET_USED} The template group http/exposures did not fit the limits of one run. Raise max_requests or the workflow request rate.`
        );
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('stops a tool whose refusals outgrow the record and stores only what is on record', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        let stopped = false;
        const run = fakeTool([], async (proxyUrl, toolRun) => {
          if (groupOf(toolRun) !== 'http/exposures') {
            await throughProxy(proxyUrl, `${target.origin}/server-status`);
            return '';
          }
          await throughProxy(proxyUrl, `${target.origin}/ok`);
          for (let index = 0; index < 5; index += 1)
            await throughProxy(proxyUrl, `${target.origin}/admin/r${index}`);
          stopped = toolRun.signal.aborted;
          // What happens after the record is full is not on record, forwarded or not.
          await throughProxy(proxyUrl, `${target.origin}/late`);
          await throughProxy(proxyUrl, `${target.origin}/after?_method=PUT`);
          return [
            template('on-record', `${target.origin}/ok`),
            template('forwarded-late', `${target.origin}/late`),
            // The tool read the proxy's own refusal here, and the record does not show it.
            template('proxy-answer', `${target.origin}/after?_method=PUT`),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run, maxTrackedTargets: 5 })(
          job(workflowId, { profiles: ['exposures', 'misconfiguration'] }),
          context(scanner)
        )) as Summary;
        expect(stopped).toBe(true);
        const full =
          'The run refused more requests than it keeps on record. Matches without a forwarded request on record were discarded.';
        expect(summary).toMatchObject({
          exits: ['http/exposures: aborted', 'http/misconfiguration: exited 0'],
          halted: null,
          stopped: full,
          // The group is not covered, and the next group still ran with a record of its own.
          completed_groups: ['http/misconfiguration'],
          remaining_groups: 1,
          matches: 3,
          candidates_created: 1,
          unanswered_matches: 2,
        });
        expect(await titles(owner, workflowId)).toEqual([
          `Template on-record at ${target.origin}/ok`,
        ]);
        // A record that stopped cannot say that this URL was never refused either.
        const [kept] = await owner<{ reproduction: string }[]>`
          select reproduction from redteam_findings where workflow_id = ${workflowId}`;
        expect(kept?.reproduction).toContain(
          'The proxy refused requests of the run whose target is not on record. Verify before accepting.'
        );
        const [evidence] = await laneEvidence(owner, workflowId);
        expect(evidence?.summary).toContain(`1 of 2 template groups covered. ${full}`);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('does not count a group as covered when the tool broke or its requests were refused', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const origin = `http://localhost:${target.port}`;
        const workflowId = await seed(owner, origin, {
          scopes: [
            { pattern: `localhost:${target.port}` },
            { pattern: `${origin}/admin/*`, exclude: true },
          ],
        });
        const config = await snapshot(root, [
          'http/exposures',
          'http/misconfiguration',
          'http/technologies',
          'http/exposed-panels',
          'http/vulnerabilities',
          'http/cves/2026',
        ]);
        // The name resolves to the loopback target, except for one request of one group.
        let failNext = false;
        const resolve = (): Promise<LookupAddress[]> => {
          if (failNext) {
            failNext = false;
            return Promise.reject(new Error('synthetic DNS failure'));
          }
          return Promise.resolve([{ address: '127.0.0.1', family: 4 }]);
        };
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          switch (groupOf(toolRun)) {
            case 'http/exposures':
              // The tool broke after a match: the match is kept, the group is not covered.
              await throughProxy(proxyUrl, `${origin}/.git/config`);
              return {
                kind: 'exited',
                code: 2,
                stdout: template('git-config', `${origin}/.git/config`),
              };
            case 'http/misconfiguration':
              await throughProxy(proxyUrl, `${origin}/server-status`);
              return '';
            case 'http/technologies':
              // What nuclei does when its filters leave no template of the directory.
              return {
                kind: 'exited',
                code: 1,
                stdout: '',
                stderr: '[FTL] Could not run nuclei: no templates provided for scan\n',
              };
            case 'http/exposed-panels':
              // Every request was refused, so the clean exit says nothing about the target.
              await throughProxy(proxyUrl, `${origin}/admin/panel`);
              return '';
            case 'http/vulnerabilities':
              await throughProxy(proxyUrl, `${origin}/one`);
              failNext = true;
              await throughProxy(proxyUrl, `${origin}/two`);
              return '';
            default:
              await throughProxy(proxyUrl, `${origin}/cve`);
              return { kind: 'killed', stdout: '' };
          }
        });
        const handler = redteamTemplates({ ...config, run, resolve });
        const input = {
          profiles: [
            'exposures',
            'misconfiguration',
            'technologies',
            'exposed-panels',
            'vulnerabilities',
            'cves',
          ],
        };
        const summary = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(summary).toMatchObject({
          exits: [
            'http/exposures: exited 2',
            'http/misconfiguration: exited 0',
            'http/technologies: no template to run',
            'http/exposed-panels: exited 0',
            'http/vulnerabilities: exited 0',
            'http/cves/2026: killed',
          ],
          halted: null,
          // The first reason a group was not covered; the later groups still ran.
          stopped: 'The tool ended early (exited 2).',
          abnormal_exits: ['http/exposures: exited 2', 'http/cves/2026: killed'],
          incomplete_groups: [
            'http/exposures: The tool ended early (exited 2).',
            'http/exposed-panels: No request of a template group reached the target.',
            'http/vulnerabilities: The rate limit, the DNS policy or the connection limit of the proxy refused requests of a template group.',
            'http/cves/2026: The tool ended early (killed).',
          ],
          completed_groups: ['http/misconfiguration'],
          skipped_groups: ['http/technologies'],
          remaining_groups: 4,
          candidates_created: 1,
        });
        expect(summary.refusal_reasons).toEqual({
          'The target is outside the engagement scope.': 1,
          'DNS or private-address policy refused the target.': 1,
        });
        const [evidence] = await laneEvidence(owner, workflowId);
        expect(evidence?.summary).toBe(
          'Template run with nuclei (exposures, misconfiguration, technologies, exposed-panels, vulnerabilities, cves): 4 requests, 1 matches, 1 new candidates for review, 1 of 6 template groups covered. The tool ended abnormally (http/exposures: exited 2; http/cves/2026: killed). No request of a template group reached the target. The rate limit, the DNS policy or the connection limit of the proxy refused requests of a template group.'
        );
        // The next run takes the covered group as done and runs every other group again.
        recorded.length = 0;
        const again = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(again.resumed_groups).toBe(1);
        expect(recorded.map(groupOf)).toEqual([
          'http/exposures',
          'http/technologies',
          'http/exposed-panels',
          'http/vulnerabilities',
          'http/cves/2026',
        ]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('does not trust a clean exit when the proxy turned connections of the tool away', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures']);
        let busy = 0;
        const run = fakeTool([], async (proxyUrl) => {
          const proxy = new URL(proxyUrl);
          // The tool holds the only socket of this proxy, so its next connection is turned
          // away with the proxy's own answer, before the proxy reads what it asked for.
          const held = net.connect(Number(proxy.port), proxy.hostname);
          await once(held, 'connect');
          // The proxy answers 503 and closes at once; a client that is still writing its
          // request can see the close before the answer. Both are the same refusal.
          busy = await throughProxy(proxyUrl, `${target.origin}/.git/config`).catch(() => 503);
          held.destroy();
          let status = 503;
          while (status === 503)
            status = await throughProxy(proxyUrl, `${target.origin}/.git/config?v=1`).catch(
              () => 503
            );
          return [
            template('forwarded', `${target.origin}/.git/config?v=1`),
            // The URL of the request that was turned away: not on record, at a forwarded path.
            template('turned-away', `${target.origin}/.git/config`),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run, proxySockets: 1 })(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(busy).toBe(503);
        const throttled =
          'The rate limit, the DNS policy or the connection limit of the proxy refused requests of a template group.';
        expect(summary).toMatchObject({
          exits: ['http/exposures: exited 0'],
          halted: null,
          stopped: throttled,
          incomplete_groups: [`http/exposures: ${throttled}`],
          completed_groups: [],
          remaining_groups: 1,
          requests: 1,
          candidates_created: 2,
          // No gate refusal happened; the count of its own shows what the tool met.
          refusal_reasons: {},
        });
        expect(summary.turned_away).toBeGreaterThanOrEqual(1);
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings
          where workflow_id = ${workflowId} order by title`;
        expect(stored.map((entry) => entry.title)).toEqual([
          `Template forwarded at ${target.origin}/.git/config`,
          `Template turned-away at ${target.origin}/.git/config`,
        ]);
        // Which request the proxy turned away is not on record, so neither match is certain.
        const caution =
          'The proxy refused requests of the run whose target is not on record. Verify before accepting.';
        expect(stored.map((entry) => entry.reproduction.includes(caution))).toEqual([true, true]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('stores no match of the group that an interrupted job was running', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        const interrupt = new AbortController();
        const run = fakeTool(recorded, async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          interrupt.abort();
          return template('git-config', `${target.origin}/.git/config`);
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, {
            profiles: ['exposures', 'misconfiguration'],
            pipeline: { accept_discovered: false, steps: [] },
          }),
          { db: scanner, signal: interrupt.signal, heartbeat: () => Promise.resolve() }
        )) as Summary;
        // The request was forwarded and the tool printed its match, but the job that would
        // answer for it was interrupted. A stop at the request budget is another matter: see
        // the budget test, where the matches are kept.
        expect(recorded).toHaveLength(1);
        expect(summary).toMatchObject({
          exits: ['http/exposures: aborted'],
          halted: null,
          completed_groups: [],
          matches: 0,
          candidates_created: 0,
          next_stage: null,
        });
        expect(await titles(owner, workflowId)).toEqual([]);
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The assessment ended at the templates stage: The job was cancelled.',
        ]);
        // An interruption while the first match of a group is written: that candidate is
        // rolled back, the ones after it are not written, and the group is not covered.
        const midway = await seed(owner, target.origin);
        const late = new AbortController();
        let finished = false;
        const three = fakeTool([], async (proxyUrl) => {
          for (const path of ['/one', '/two', '/three'])
            await throughProxy(proxyUrl, `${target.origin}${path}`);
          finished = true;
          return ['/one', '/two', '/three']
            .map((path) => template(`match${path.replace('/', '-')}`, `${target.origin}${path}`))
            .join('\n');
        });
        const partly = (await redteamTemplates({
          ...config,
          run: three,
          now: () => {
            if (finished) late.abort();
            return new Date();
          },
        })(job(midway, { profiles: ['exposures'] }), {
          db: scanner,
          signal: late.signal,
          heartbeat: () => Promise.resolve(),
        })) as Summary;
        expect(partly).toMatchObject({
          matches: 3,
          candidates_created: 0,
          completed_groups: [],
        });
        expect(await titles(owner, midway)).toEqual([]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('fails a run whose tool broke before any request reached the target', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        const input = {
          profiles: ['exposures', 'misconfiguration'],
          pipeline: { accept_discovered: false, steps: [] },
        };
        const exits: ToolExit[] = [
          { kind: 'exited', code: 2, stdout: '' },
          { kind: 'killed', stdout: '' },
          { kind: 'oversize', stdout: template('cut', `${target.origin}/`) },
        ];
        for (const exit of exits) {
          const workflowId = await seed(owner, target.origin);
          const label = exit.kind === 'exited' ? 'exited 2' : exit.kind;
          await expect(
            redteamTemplates({ ...config, run: fakeTool([], () => Promise.resolve(exit)) })(
              job(workflowId, input),
              context(scanner)
            )
          ).rejects.toThrow(
            `the template tool ended with an error before it reached the target (${label})`
          );
          expect(await assessmentNotes(owner, workflowId)).toEqual([
            `The assessment ended at the templates stage: ${STAGE_FAILED_NOTE}`,
          ]);
          // No summary, so no group of such a run can count as covered later.
          expect(await laneEvidence(owner, workflowId)).toEqual([]);
          expect(await titles(owner, workflowId)).toEqual([]);
        }
        expect(target.seen).toEqual([]);
        // A directory without a usable template is not a broken tool: nothing ran, nothing failed.
        const empty = await seed(owner, target.origin);
        const idle = (await redteamTemplates({
          ...config,
          run: fakeTool([], () =>
            Promise.resolve({
              kind: 'exited',
              code: 1,
              stdout: '',
              stderr: '[FTL] Could not run nuclei: no templates provided for scan\n',
            })
          ),
        })(job(empty, input), context(scanner))) as Summary;
        expect(idle).toMatchObject({
          stopped: null,
          abnormal_exits: [],
          completed_groups: [],
          skipped_groups: ['http/exposures', 'http/misconfiguration'],
          remaining_groups: 0,
        });
        expect(await assessmentNotes(owner, empty)).toEqual([
          'The assessment finished with the templates stage.',
        ]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('continues an unfinished run only when the later run is allowed the same things', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const other = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const groups = ['http/cves/2025', 'http/cves/2026', 'http/technologies'];
        const config = await snapshot(root, groups);
        const moved = await snapshot(other, groups);
        // One template of the snapshot, so that its content can change.
        const templateFile = join(root, 'http', 'cves', '2026', 'synthetic.yaml');
        const written = new Date('2026-05-01T00:00:00Z');
        await writeFile(templateFile, 'id: synthetic-one\n');
        await utimes(templateFile, written, written);
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          for (let index = 0; index < 6; index += 1)
            await throughProxy(proxyUrl, `${target.origin}/${groupOf(toolRun)}/${index}`);
          return '';
        });
        const handler = redteamTemplates({ ...config, run });
        /** Runs once and returns how many groups it took over and which ones it started. */
        const attempt = async (
          input: Record<string, unknown>,
          use = handler
        ): Promise<{ resumed: unknown; ran: string[]; key: unknown; remaining: unknown }> => {
          recorded.length = 0;
          const summary = (await use(
            job(workflowId, { profiles: ['cves'], ...input }),
            context(scanner)
          )) as Summary;
          return {
            resumed: summary.resumed_groups,
            ran: recorded.map(groupOf),
            key: summary.resume_key,
            remaining: summary.remaining_groups,
          };
        };
        // The budget ends inside the second group.
        const first = await attempt({ max_requests: 10 });
        expect(first).toMatchObject({ resumed: 0, remaining: 1 });
        expect(first.ran).toEqual(['http/cves/2026', 'http/cves/2025']);
        expect(first.key).toMatch(/^[0-9a-f]{64}$/);
        // A note that the tool could not start is newer than that progress and is not progress.
        await expect(
          redteamTemplates({ scratchDir: config.scratchDir, templatesRoot: root })(
            job(workflowId, { profiles: ['cves'] }),
            context(scanner)
          )
        ).rejects.toThrow('the nuclei binary is not configured for this scanner');
        // A run with write methods is another run: it starts from the beginning.
        const writing = await attempt({ max_requests: 10, include_mutating: true });
        expect(writing).toMatchObject({ resumed: 0, remaining: 1 });
        expect(writing.ran).toEqual(['http/cves/2026', 'http/cves/2025']);
        expect(writing.key).not.toBe(first.key);
        // The same run as the first continues it, although neither newer row is its own. The
        // request budget is not part of what a run is allowed to test.
        const second = await attempt({ max_requests: 100 });
        expect(second).toMatchObject({ resumed: 1, remaining: 0, key: first.key });
        expect(second.ran).toEqual(['http/cves/2025']);
        // Unfinished again, then each other difference on its own.
        expect(await attempt({ max_requests: 10 })).toMatchObject({ resumed: 0, remaining: 1 });
        await owner`update redteam_workflows set forbidden_classes = array['xss']
          where id = ${workflowId}`;
        const ruled = await attempt({ max_requests: 10 });
        expect(ruled).toMatchObject({ resumed: 0, remaining: 1 });
        expect(ruled.key).not.toBe(first.key);
        await owner`update redteam_workflows set forbidden_classes = '{}' where id = ${workflowId}`;
        const elsewhere = await attempt(
          { max_requests: 10 },
          redteamTemplates({ ...moved, scratchDir: config.scratchDir, run })
        );
        expect(elsewhere).toMatchObject({ resumed: 0, remaining: 1 });
        expect(elsewhere.key).not.toBe(first.key);
        await owner`
          insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${workflowId}, ${`tool-${randomUUID()}`}, 'route',
            ${`http://localhost:${target.port}/other-origin`}, 'GET', 'anyone', '[]'::jsonb, 'test')`;
        await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
          values (${workflowId}, ${`localhost:${target.port}`}, false)`;
        const wider = await attempt({ max_requests: 10 });
        expect(wider).toMatchObject({ resumed: 0, remaining: 1 });
        expect(wider.key).not.toBe(first.key);
        await owner`delete from redteam_surfaces
          where workflow_id = ${workflowId} and location like '%/other-origin'`;
        await owner`delete from redteam_scope_rules
          where workflow_id = ${workflowId} and pattern = ${`localhost:${target.port}`}`;
        // A scope rule that changes what may be requested, on the same origins.
        await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
          values (${workflowId}, ${`${target.origin}/http/cves/2025/5`}, true)`;
        const narrower = await attempt({ max_requests: 10 });
        expect(narrower).toMatchObject({ resumed: 0, remaining: 1 });
        expect(narrower.key).not.toBe(first.key);
        await owner`delete from redteam_scope_rules
          where workflow_id = ${workflowId} and pattern = ${`${target.origin}/http/cves/2025/5`}`;
        // A method that was forbidden is permitted, or the other way round. A group counts as
        // covered although requests of a forbidden method were refused, so it starts again.
        await owner`update redteam_workflows set forbidden_methods = array['POST', 'PUT']
          where id = ${workflowId}`;
        const forbidding = await attempt({ max_requests: 10 });
        expect(forbidding).toMatchObject({ resumed: 0, remaining: 1 });
        expect(forbidding.key).not.toBe(first.key);
        // The same methods, named twice and in another order, are the same rules.
        await owner`update redteam_workflows set forbidden_methods = array['PUT', 'POST', 'PUT']
          where id = ${workflowId}`;
        expect(await attempt({ max_requests: 100 })).toMatchObject({
          resumed: 1,
          key: forbidding.key,
        });
        await owner`update redteam_workflows set forbidden_methods = '{}' where id = ${workflowId}`;
        // One template is edited in place, and its times are put back: the directories and
        // the file look as before, but the snapshot is another one.
        // The two texts have one length.
        await writeFile(templateFile, 'id: synthetic-two\n');
        await utimes(templateFile, written, written);
        expect('id: synthetic-two\n').toHaveLength('id: synthetic-one\n'.length);
        const edited = await attempt({ max_requests: 10 });
        expect(edited).toMatchObject({ resumed: 0, remaining: 1 });
        expect(edited.key).not.toBe(first.key);
        await writeFile(templateFile, 'id: synthetic-one\n');
        await utimes(templateFile, written, written);
        // A directory that only has another time holds the same snapshot.
        const later = new Date('2026-06-01T00:00:00Z');
        await utimes(join(root, 'http', 'cves'), later, later);
        // With the first run's rules, origins and snapshot back, its progress counts again.
        const last = await attempt({ max_requests: 100 });
        expect(last).toMatchObject({ resumed: 1, remaining: 0, key: first.key });
        expect(last.ran).toEqual(['http/cves/2025']);
        // Other profiles are another run; the order in which they are named is not.
        const pair = await attempt({ profiles: ['cves', 'technologies'], max_requests: 100 });
        const swapped = await attempt({ profiles: ['technologies', 'cves'], max_requests: 100 });
        expect(pair.key).not.toBe(first.key);
        expect(swapped.key).toBe(pair.key);
        expect(swapped.ran).toEqual(['http/technologies', 'http/cves/2026', 'http/cves/2025']);
        // The helper files that templates read are part of the snapshot. What nuclei writes
        // into the root of a snapshot is not.
        await mkdir(join(root, 'helpers'));
        await writeFile(join(root, 'helpers', 'payloads.txt'), 'synthetic\n');
        const helped = await attempt({ profiles: ['cves', 'technologies'], max_requests: 100 });
        expect(helped.key).not.toBe(pair.key);
        await writeFile(join(root, '.templates-index'), 'synthetic index\n');
        const indexed = await attempt({ profiles: ['cves', 'technologies'], max_requests: 100 });
        expect(indexed.key).toBe(helped.key);
        // A snapshot that holds a link cannot be told apart by its content. A run on it has
        // no key: it does not continue an earlier run, and no later run continues it.
        await symlink(join(root, 'http', 'cves'), join(root, 'http', 'technologies', 'link'));
        const unknown = await attempt({ profiles: ['cves', 'technologies'], max_requests: 10 });
        expect(unknown).toMatchObject({ resumed: 0, remaining: 2, key: null });
        expect(unknown.ran).toEqual(['http/cves/2026', 'http/cves/2025']);
        const unknownAgain = await attempt({
          profiles: ['cves', 'technologies'],
          max_requests: 10,
        });
        expect(unknownAgain).toMatchObject({ resumed: 0, remaining: 2, key: null });
        expect(unknownAgain.ran).toEqual(['http/cves/2026', 'http/cves/2025']);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
        await rm(other, { recursive: true, force: true });
      }
    }));

  it('does not count a fuzzing group without a target as covered, and starts over when one is mapped', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        await owner`update redteam_surfaces set params = '[]'::jsonb where workflow_id = ${workflowId}`;
        const config = await snapshot(root, ['dast', 'http/cves/2025', 'http/cves/2026']);
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          for (let index = 0; index < 6; index += 1)
            await throughProxy(proxyUrl, `${target.origin}/${groupOf(toolRun)}/${index}`);
          return '';
        });
        const handler = redteamTemplates({ ...config, run });
        // A run with nothing to fuzz is a finished run: the group is not covered, and not left over.
        const alone = (await handler(
          job(workflowId, { profiles: ['dast'] }),
          context(scanner)
        )) as Summary;
        expect(recorded).toEqual([]);
        expect(alone).toMatchObject({
          exits: ['dast: no parameterised target'],
          stopped: null,
          completed_groups: [],
          skipped_groups: ['dast'],
          remaining_groups: 0,
        });
        // An unfinished run that had nothing to fuzz.
        const input = { profiles: ['dast', 'cves'], max_requests: 10 };
        const first = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(recorded.map(groupOf)).toEqual(['http/cves/2026', 'http/cves/2025']);
        expect(first).toMatchObject({
          stopped: BUDGET_USED,
          completed_groups: ['http/cves/2026'],
          skipped_groups: ['dast'],
          remaining_groups: 1,
        });
        // The same run again continues the first one, and the group is still not covered.
        recorded.length = 0;
        const again = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(recorded.map(groupOf)).toEqual(['http/cves/2025']);
        expect(again).toMatchObject({
          resumed_groups: 1,
          resume_key: first.resume_key,
          completed_groups: ['http/cves/2026', 'http/cves/2025'],
          skipped_groups: ['dast'],
          remaining_groups: 0,
        });
        // An unfinished run once more, and then a parameter is mapped. The targets of the run
        // are no longer the same, so the next run starts over, and it fuzzes the parameter.
        const unfinished = (await handler(job(workflowId, input), context(scanner))) as Summary;
        expect(unfinished).toMatchObject({ resumed_groups: 0, remaining_groups: 1 });
        await owner`
          update redteam_surfaces
          set params = ${owner.json([{ name: 'q', in: 'query', tags: ['example:ledger'] }])}
          where workflow_id = ${workflowId}`;
        recorded.length = 0;
        const second = (await handler(
          job(workflowId, { ...input, max_requests: 100 }),
          context(scanner)
        )) as Summary;
        expect(recorded.map(groupOf)).toEqual(['dast', 'http/cves/2026', 'http/cves/2025']);
        expect(recorded[0]?.args).toContain('-dast');
        expect(second.resume_key).not.toBe(first.resume_key);
        expect(second).toMatchObject({
          stopped: null,
          resumed_groups: 0,
          completed_groups: ['dast', 'http/cves/2026', 'http/cves/2025'],
          skipped_groups: [],
          remaining_groups: 0,
        });
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('says when a group does not fit one run and lets the other groups run first next time', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/cves/2024', 'http/cves/2025', 'http/cves/2026']);
        // The newest group needs twelve requests; the other two need three each.
        const run = fakeTool(recorded, async (proxyUrl, toolRun) => {
          const group = groupOf(toolRun);
          for (let index = 0; index < (group === 'http/cves/2026' ? 12 : 3); index += 1)
            await throughProxy(proxyUrl, `${target.origin}/${group}/${index}`);
          return '';
        });
        const handler = redteamTemplates({ ...config, run });
        const attempt = async (maxRequests: number): Promise<Summary> => {
          recorded.length = 0;
          return (await handler(
            job(workflowId, { profiles: ['cves'], max_requests: maxRequests }),
            context(scanner)
          )) as Summary;
        };
        const note =
          'The template group http/cves/2026 did not fit the limits of one run. Raise max_requests or the workflow request rate.';
        const first = await attempt(10);
        expect(recorded.map(groupOf)).toEqual(['http/cves/2026']);
        expect(first).toMatchObject({
          stopped: BUDGET_USED,
          limit_note: note,
          unfit_groups: ['http/cves/2026'],
          completed_groups: [],
          remaining_groups: 3,
        });
        // The same limits again: the other groups are covered first, and the run says again
        // that the large group does not fit, instead of starting it from zero without a word.
        const second = await attempt(10);
        expect(recorded.map(groupOf)).toEqual([
          'http/cves/2025',
          'http/cves/2024',
          'http/cves/2026',
        ]);
        expect(second).toMatchObject({
          stopped: BUDGET_USED,
          limit_note: note,
          unfit_groups: ['http/cves/2026'],
          completed_groups: ['http/cves/2025', 'http/cves/2024'],
          remaining_groups: 1,
        });
        // With a budget that holds it, the group is covered and the profile is finished.
        const third = await attempt(100);
        expect(recorded.map(groupOf)).toEqual(['http/cves/2026']);
        expect(third).toMatchObject({
          stopped: null,
          limit_note: null,
          unfit_groups: [],
          completed_groups: ['http/cves/2025', 'http/cves/2024', 'http/cves/2026'],
          remaining_groups: 0,
        });
        const evidence = await laneEvidence(owner, workflowId);
        expect(evidence.map((entry) => entry.summary.endsWith(`${BUDGET_USED} ${note}`))).toEqual([
          true,
          true,
          false,
        ]);
        // A group that a limit cut after other groups had used part of it is not called too large.
        const shared = await seed(owner, target.origin);
        recorded.length = 0;
        const cut = (await redteamTemplates({
          ...config,
          run: fakeTool(recorded, async (proxyUrl, toolRun) => {
            for (let index = 0; index < 6; index += 1)
              await throughProxy(proxyUrl, `${target.origin}/${groupOf(toolRun)}/${index}`);
            return '';
          }),
        })(job(shared, { profiles: ['cves'], max_requests: 10 }), context(scanner))) as Summary;
        expect(cut).toMatchObject({ stopped: BUDGET_USED, limit_note: null, unfit_groups: [] });
        // The time limit is the other limit a group may not fit.
        const slow = await seed(owner, target.origin);
        const timed = (await redteamTemplates({
          ...config,
          run: fakeTool([], async (proxyUrl, toolRun) => {
            await throughProxy(proxyUrl, `${target.origin}/${groupOf(toolRun)}/0`);
            return { kind: 'timed_out', stdout: '' };
          }),
        })(job(slow, { profiles: ['cves'] }), context(scanner))) as Summary;
        expect(timed).toMatchObject({
          exits: ['http/cves/2026: timed_out'],
          stopped: 'The run reached its time limit.',
          limit_note: note,
          unfit_groups: ['http/cves/2026'],
        });
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('reports what the candidate limit and the output limit left out, and names the parameter', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'dast']);
        const hostile = `a\nb\u202e${'x'.repeat(600)}`;
        const long = `${target.origin}/${'p'.repeat(450)}?q=1`;
        const run = fakeTool([], async (proxyUrl, toolRun) => {
          if (groupOf(toolRun) === 'dast') {
            await throughProxy(proxyUrl, `${target.origin}/search?q=1&lang=2`);
            await throughProxy(proxyUrl, long);
            const at = `${target.origin}/search?q=1&lang=2`;
            return [
              template('reflection', at, { fuzzing_parameter: 'q' }),
              template('reflection', at, { fuzzing_parameter: 'lang' }),
              template('hostile', at, { fuzzing_parameter: hostile }),
              template('long', long, { fuzzing_parameter: 'q' }),
            ].join('\n');
          }
          await throughProxy(proxyUrl, `${target.origin}/`);
          // 205 matches that would be candidates, then more lines than one group may report.
          return Array.from({ length: 520 }, (_value, index) =>
            template(`t-${index}`, `${target.origin}/`, {
              info: { severity: index < 205 ? 'low' : 'info' },
            })
          ).join('\n');
        });
        const handler = redteamTemplates({ ...config, run });
        const first = (await handler(
          job(workflowId, { profiles: ['dast'] }),
          context(scanner)
        )) as Summary;
        expect(first).toMatchObject({
          matches: 4,
          candidates_created: 4,
          candidates_over_limit: 0,
          output_truncated: false,
        });
        // Two parameters of one path are two candidates.
        const named = await titles(owner, workflowId);
        expect(named.slice(2)).toEqual([
          `Template reflection at ${target.origin}/search (parameter lang)`,
          `Template reflection at ${target.origin}/search (parameter q)`,
        ]);
        // A hostile name is bounded and printable.
        expect(named[0]).toBe(
          `Template hostile at ${target.origin}/search (parameter a\\u{a}b\\u{202e}${'x'.repeat(85)})`
        );
        // A long title is cut before the parameter, not through it.
        expect(named[1]).toHaveLength(500);
        expect(named[1]?.startsWith(`Template long at ${target.origin}/ppp`)).toBe(true);
        expect(named[1]?.endsWith('ppp (parameter q)')).toBe(true);
        const second = (await handler(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(second).toMatchObject({
          matches: 500,
          candidates_created: 200,
          candidates_existing: 0,
          candidates_over_limit: 5,
          informational_matches: 295,
          output_truncated: true,
          // A group of which matches were left out is not covered: a later run that
          // continues this one must run it again, not skip it.
          completed_groups: [],
          incomplete_groups: [
            'http/exposures: Matches of the group were left out at the candidate limit of one run.',
          ],
        });
        const evidence = await laneEvidence(owner, workflowId);
        expect(evidence[1]?.summary).toBe(
          'Template run with nuclei (exposures): 1 requests, 500 matches, 200 new candidates for review, 0 of 1 template groups covered. 5 more matches were left out at the limit of 200 new candidates for one run. Their groups are not covered and run again next time. The tool reported more matches than one template group may.'
        );
        expect(evidence[0]?.summary).toBe(
          'Template run with nuclei (dast): 2 requests, 4 matches, 4 new candidates for review, 1 of 1 template groups covered.'
        );
        // What was left out is not lost: the next run stores it.
        const third = (await handler(
          job(workflowId, { profiles: ['exposures'] }),
          context(scanner)
        )) as Summary;
        expect(third).toMatchObject({
          candidates_created: 5,
          candidates_existing: 200,
          candidates_over_limit: 0,
        });
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('stores an exposure match beside a native exposure proof of the surface, with a caution', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/misconfiguration']);
        for (const location of ['/reports', '/.git/config'])
          await owner`
            insert into redteam_surfaces (workflow_id, dedupe_key, kind, location, method, reach, params, source)
            values (${workflowId}, ${`tool-${randomUUID()}`}, 'route', ${location}, 'GET', 'anyone',
              '[]'::jsonb, 'test')`;
        const surfaces = await owner<{ id: string; location: string }[]>`
          select id, location from redteam_surfaces where workflow_id = ${workflowId}`;
        const surface = (location: string): string =>
          surfaces.find((entry) => entry.location === location)!.id;
        const check = async (location: string, status: string, note: string): Promise<string> =>
          (
            await owner<{ id: string }[]>`
              insert into redteam_checks
                (workflow_id, surface_id, check_class, risk_score, priority, rationale, status, note,
                 required_principals, auto_probe)
              values (${workflowId}, ${surface(location)}, 'exposure', 50, 'medium', 'test',
                ${status}, ${note}, 'none', 'none') returning id`
          )[0]!.id;
        const proven = await check(
          '/search',
          'todo',
          'Active check candidate pending human review'
        );
        await check('/reports', 'pass', 'Resisted panoptes-active-v1. 2 of 2 cases ran.');
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${proven}, ${surface('/search')}, 'Credentialed cross-origin read',
            'medium', 'likely', 'native', 'native', 'native', 'pending')`;
        // A sensitive file at a mapped path is proven by the ledger check of that surface, by
        // its content. That is the one exposure proof that stands for a template match there.
        const file = await check(
          '/.git/config',
          'todo',
          'Active check candidate pending human review'
        );
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${file}, ${surface('/.git/config')},
            'Git repository configuration exposed at GET /.git/config', 'medium', 'confirmed',
            'Catalog panoptes-active-v1, technique exposure-file (git-config).', 'native', 'native',
            'pending')`;
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/search`);
          await throughProxy(proxyUrl, `${target.origin}/reports`);
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          return [
            template('git-config', `${target.origin}/.git/config`, {
              info: { tags: ['config', 'git', 'exposure'] },
            }),
            template('cors-misconfig', `${target.origin}/search`, {
              info: { tags: ['cors', 'misconfig'] },
            }),
            template('cors-misconfig', `${target.origin}/reports`, {
              info: { tags: ['cors', 'misconfig'] },
            }),
            // A match without an exposure tag is of another class than the native proof.
            template('header-injection', `${target.origin}/search`, { info: { tags: ['crlf'] } }),
          ].join('\n');
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['misconfiguration'] }),
          context(scanner)
        )) as Summary;
        // The class has many techniques. That the native check proved one of them on a surface
        // does not say that a template match there is the same weakness: it is stored, marked.
        expect(summary).toMatchObject({
          matches: 4,
          corroborated_matches: 1,
          candidates_created: 3,
        });
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings
          where workflow_id = ${workflowId} and check_id is null order by title`;
        expect(stored.map((entry) => entry.title)).toEqual([
          `Template cors-misconfig at ${target.origin}/reports`,
          `Template cors-misconfig at ${target.origin}/search`,
          `Template header-injection at ${target.origin}/search`,
        ]);
        const unnamed =
          'The native check proved this class on this surface, and the template names no input. Verify whether this is the same weakness.';
        expect(stored.map((entry) => entry.reproduction.includes(unnamed))).toEqual([
          false,
          true,
          false,
        ]);
        // The native exposure check tests one technique, so that it resisted is no caution.
        expect(stored[0]?.reproduction).not.toContain('Caution:');
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('ends the run and its chain when the rules change between two groups', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        // The rules change right after the first group stored its match: after that group was
        // checked, and before the next one starts.
        await owner.unsafe(`
          create function test_forbid_after_match() returns trigger language plpgsql
            security definer as $$
          begin
            update redteam_workflows set forbidden_classes = array['xss']
              where id = new.workflow_id;
            return new;
          end $$;
          create trigger test_forbid_after_match after insert on redteam_findings
            for each row execute function test_forbid_after_match();`);
        const run = fakeTool(recorded, async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          return template('git-config', `${target.origin}/.git/config`);
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, {
            profiles: ['exposures', 'misconfiguration'],
            pipeline: { accept_discovered: false, steps: [] },
          }),
          context(scanner)
        )) as Summary;
        // The second group never started with arguments from rules that no longer hold. What
        // the first group found and covered under the rules of its time stays.
        expect(recorded).toHaveLength(1);
        expect(summary).toMatchObject({
          exits: ['http/exposures: exited 0'],
          halted: 'The engagement rules changed during the run.',
          completed_groups: ['http/exposures'],
          remaining_groups: 1,
          candidates_created: 1,
          next_stage: null,
        });
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The assessment ended at the templates stage: The engagement rules changed during the run.',
        ]);
        // The next run starts under the new rules, so it does not continue this one.
        recorded.length = 0;
        const next = (await redteamTemplates({ ...config, run })(
          job(workflowId, { profiles: ['exposures', 'misconfiguration'] }),
          context(scanner)
        )) as Summary;
        expect(next).toMatchObject({ halted: null, resumed_groups: 0 });
        expect(recorded).toHaveLength(2);
        expect(next.resume_key).not.toBe(summary.resume_key);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));

  it('ends the run and its chain when the rules changed by the time the tool exited', () =>
    withScannerTestDb(async (scanner, owner) => {
      const target = await startTarget();
      const root = await scratch();
      const recorded: Recorded[] = [];
      try {
        const workflowId = await seed(owner, target.origin);
        const config = await snapshot(root, ['http/exposures', 'http/misconfiguration']);
        const run = fakeTool(recorded, async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          // The rules change, and the tool sends nothing more that could notice it.
          await owner`update redteam_workflows set forbidden_classes = array['xss']
            where id = ${workflowId}`;
          return template('git-config', `${target.origin}/.git/config`);
        });
        const summary = (await redteamTemplates({ ...config, run })(
          job(workflowId, {
            profiles: ['exposures', 'misconfiguration'],
            pipeline: { accept_discovered: false, steps: [] },
          }),
          context(scanner)
        )) as Summary;
        expect(recorded).toHaveLength(1);
        expect(summary).toMatchObject({
          exits: ['http/exposures: exited 0'],
          halted: 'The engagement rules changed during the run.',
          stopped: null,
          completed_groups: [],
          matches: 0,
          candidates_created: 0,
          next_stage: null,
        });
        expect(await titles(owner, workflowId)).toEqual([]);
        expect(await assessmentNotes(owner, workflowId)).toEqual([
          'The assessment ended at the templates stage: The engagement rules changed during the run.',
        ]);
      } finally {
        await target.close();
        await rm(root, { recursive: true, force: true });
      }
    }));
});

describe('bundled tool process', () => {
  const start = (command: string, args: readonly string[], home: string): Promise<ToolExit> =>
    runTool({
      command,
      args,
      cwd: home,
      home,
      timeoutMs: 60_000,
      signal: new AbortController().signal,
    });

  it('reads a binary that cannot be executed as missing and keeps the exit code of one that can', async () => {
    const home = await scratch();
    try {
      const unusable = join(home, 'tool-without-exec-bit');
      await writeFile(unusable, '#!/bin/sh\nexit 0\n', { mode: 0o600 });
      expect(await start(unusable, [], home)).toEqual({ kind: 'missing', stdout: '' });
      expect(await start(join(home, 'absent'), [], home)).toEqual({ kind: 'missing', stdout: '' });
      // Of standard error only a bounded tail is kept, so that one fixed message can be told.
      const script =
        "process.stdout.write('out'); process.stderr.write('e'.repeat(5000) + ' tail'); process.exitCode = 3;";
      const exit = await start(process.execPath, ['-e', script], home);
      expect(exit).toMatchObject({ kind: 'exited', code: 3, stdout: 'out' });
      expect(exit.stderr).toHaveLength(2048);
      expect(exit.stderr?.endsWith('e tail')).toBe(true);
      expect(await start(process.execPath, ['-e', ''], home)).toEqual({
        kind: 'exited',
        code: 0,
        stdout: '',
      });
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  });
});
