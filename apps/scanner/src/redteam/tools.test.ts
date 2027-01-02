import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import http, {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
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

/** Stands in for a bundled binary: sends the given requests through the proxy, prints `stdout`. */
function fakeTool(
  recorded: Recorded[],
  behave: (proxyUrl: string, run: ToolRun) => Promise<string>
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

const line = (value: unknown): string => JSON.stringify(value);
type Summary = Record<string, unknown>;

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
          'Crawl with katana: 2 requests, 7 endpoints seen, 4 new surfaces stored for review.'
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
          completed_groups: ['http/exposures', 'http/misconfiguration', 'dast'],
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
            title: `Reflected value at ${target.origin}/search`,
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
        const check = async (checkClass: string, status: string, note: string): Promise<string> =>
          (
            await owner<{ id: string }[]>`
              insert into redteam_checks
                (workflow_id, surface_id, check_class, risk_score, priority, rationale, status, note,
                 required_principals, auto_probe)
              values (${workflowId}, ${surface!.id}, ${checkClass}, 50, 'medium', 'test', ${status},
                ${note}, 'none', 'none') returning id`
          )[0]!.id;
        const proven = await check('xss', 'todo', 'Active check candidate pending human review');
        await check('sqli', 'pass', 'Resisted panoptes-active-v1. 4 of 4 cases ran.');
        await owner`
          insert into redteam_findings
            (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
             remediation, review_status)
          values (${workflowId}, ${proven}, ${surface!.id}, 'Reflected HTML injection', 'medium',
            'likely', 'native', 'native', 'native', 'pending')`;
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
        const match = (id: string, tags: string[], at = '/search?q=x') =>
          line({
            'template-id': id,
            info: { name: `Template ${id}`, severity: 'high', tags },
            'matched-at': `${target.origin}${at}`,
            ...(at.includes('?') ? { fuzzing_parameter: 'q' } : {}),
          });
        const run = fakeTool([], async (proxyUrl) => {
          await throughProxy(proxyUrl, `${target.origin}/search?q=x`);
          await throughProxy(proxyUrl, `${target.origin}/.env`);
          await throughProxy(proxyUrl, `${target.origin}/.git/config`);
          return [
            match('reflected-xss', ['dast', 'xss']),
            match('error-sqli', ['dast', 'sqli']),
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
          matches: 5,
          corroborated_matches: 2,
          candidates_created: 3,
        });
        const stored = await owner<{ title: string; reproduction: string }[]>`
          select title, reproduction from redteam_findings
          where workflow_id = ${workflowId} and check_id is null
            and reproduction like 'Nuclei template %' order by title`;
        expect(stored.map((entry) => entry.title)).toEqual([
          `Template crlf at ${target.origin}/search`,
          `Template error-sqli at ${target.origin}/search`,
          `Template git-config at ${target.origin}/.git/config`,
        ]);
        expect(stored[0]?.reproduction).not.toContain('Caution:');
        expect(stored[1]?.reproduction).toContain(
          'Caution: the native active check for this class on this surface resisted'
        );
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
});
