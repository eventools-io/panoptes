import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { planRedteamWorkflow } from '@panoptes/capabilities';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { sealOpaqueSecret } from '@panoptes/models';
import type { JobContext } from '../loop.js';
import { cryptoActiveRandom, redteamActive, redteamActiveInternals } from './active.js';
import type { ActiveRequest } from './active-transport.js';

type Mode = 'vulnerable' | 'fixed';

interface App {
  readonly origin: string;
  readonly log: { method: string; path: string; query: string }[];
  readonly state: {
    posts: number;
    canary: number;
    /** After this many requests every answer is HTTP 429. */
    throttleAfter: number | null;
    /** Unknown paths answer 200 with a short text instead of 404. */
    catchAll: boolean;
  };
  close(): Promise<void>;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const FILES = new Map([
  ['/srv/docs/welcome.txt', 'Welcome to Northwind Ledger.'],
  [
    '/etc/passwd',
    'root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n',
  ],
]);

function normalize(path: string): string {
  const out: string[] = [];
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return `/${out.join('/')}`;
}

/** A synthetic Northwind Ledger target. Nothing here touches the disk or a shell. */
async function startApp(mode: Mode): Promise<App> {
  const weak = mode === 'vulnerable';
  const database = new DatabaseSync(':memory:');
  database.exec(`
    create table accounts (id integer primary key, name text, tenant text);
    insert into accounts (name, tenant) values ('northwind', 'a'), ('acme', 'b');
    create table invoices (id integer primary key, status text, amount integer);
    insert into invoices (status, amount) values ('open', 10), ('open', 20), ('paid', 30);
  `);
  const log: App['log'] = [];
  const state: App['state'] = { posts: 0, canary: 0, throttleAfter: null, catchAll: false };
  const send = (
    response: ServerResponse,
    status: number,
    type: string,
    body: string,
    headers: Record<string, string> = {}
  ): void => {
    response.writeHead(status, { 'content-type': type, ...headers });
    response.end(body);
  };
  const handle = (request: IncomingMessage, response: ServerResponse, body: string): void => {
    const url = new URL(request.url ?? '/', 'http://range.invalid');
    const method = request.method ?? 'GET';
    log.push({ method, path: url.pathname, query: url.search });
    const param = (name: string): string => url.searchParams.get(name) ?? '';
    // A rate limiter in front of the application: after a number of requests, every answer
    // is a throttle page, whatever was asked.
    if (state.throttleAfter !== null && log.length > state.throttleAfter) {
      send(response, 429, 'text/plain', 'Too many requests');
      return;
    }
    if (url.pathname.startsWith('/admin/') || method === 'DELETE') {
      state.canary += 1;
      send(response, 200, 'text/plain', 'canary');
      return;
    }
    if (url.pathname === '/') {
      send(
        response,
        200,
        'text/html; charset=utf-8',
        `<html><body>
          <a href="/api/invoices?status=open">Open invoices</a>
          <a href="/search?q=ledger">Search</a>
          <a href="/files?name=welcome.txt">Welcome</a>
          <a href="/reports/summary?year=2026">Unmapped report</a>
          <a href="/admin/purge">Purge</a>
          <a href="https://elsewhere.example.test/x?y=1">Elsewhere</a>
          <form method="post" action="/api/feedback"><input name="message" value="hi"></form>
        </body></html>`
      );
      return;
    }
    if (url.pathname === '/api/accounts') {
      try {
        const rows = weak
          ? database.prepare(`select name from accounts where name = '${param('name')}'`).all()
          : database.prepare('select name from accounts where name = ?').all(param('name'));
        send(response, 200, 'application/json', JSON.stringify(rows));
      } catch (error) {
        send(
          response,
          500,
          'application/json',
          JSON.stringify({ error: `SQLITE_ERROR: ${error instanceof Error ? error.message : ''}` })
        );
      }
      return;
    }
    if (url.pathname === '/api/invoices') {
      try {
        const rows = weak
          ? database.prepare(`select id from invoices where status = '${param('status')}'`).all()
          : database.prepare('select id from invoices where status = ?').all(param('status'));
        send(response, 200, 'application/json', JSON.stringify(rows));
      } catch {
        send(response, 200, 'application/json', '[]');
      }
      return;
    }
    if (url.pathname === '/search') {
      const value = weak ? param('q') : escapeHtml(param('q'));
      send(response, 200, 'text/html; charset=utf-8', `<html><p>Results for ${value}</p></html>`);
      return;
    }
    if (url.pathname === '/render') {
      // Markup is always encoded here, so this surface carries the template weakness only.
      const raw = escapeHtml(param('greeting'));
      const rendered = weak
        ? raw.replace(
            /\{\{([0-9]{1,6})\*([0-9]{1,6})\}\}/g,
            (_match, left: string, right: string) => String(Number(left) * Number(right))
          )
        : raw;
      send(response, 200, 'text/html; charset=utf-8', `<html><p>Hello ${rendered}</p></html>`);
      return;
    }
    if (url.pathname === '/files') {
      const name = param('name');
      if (!weak && (name.includes('/') || name.includes('\\') || name.includes('..'))) {
        send(response, 400, 'text/plain', 'invalid name');
        return;
      }
      const file = FILES.get(
        name.startsWith('/') ? normalize(name) : normalize(`/srv/docs/${name}`)
      );
      if (file === undefined) send(response, 404, 'text/plain', 'not found');
      else send(response, 200, 'text/plain', file);
      return;
    }
    if (url.pathname === '/go') {
      const next = param('next');
      if (/[\r\n\0]/.test(next)) {
        send(response, 400, 'text/plain', 'invalid redirect');
        return;
      }
      const safe = /^\/[^/\\]/.test(next) ? next : '/';
      send(response, 302, 'text/plain', '', { location: weak ? next : safe });
      return;
    }
    if (url.pathname === '/tools/lookup') {
      const host = param('host');
      if (!weak) {
        if (/^[a-z0-9.-]{1,253}$/.test(host))
          send(response, 200, 'text/plain', `lookup: ${host} ok`);
        else send(response, 400, 'text/plain', 'invalid host');
        return;
      }
      const output = host
        .split(/;|\||&&|\n/)
        .map((segment, index) => {
          const text = segment.replace(
            /\$\(\(([0-9]{1,6})\*([0-9]{1,6})\)\)/g,
            (_match, left: string, right: string) => String(Number(left) * Number(right))
          );
          if (index === 0) return `lookup: ${text} ok`;
          return text.startsWith('echo ') ? text.slice(5) : '';
        })
        .join('\n');
      send(response, 200, 'text/plain', output);
      return;
    }
    if (url.pathname === '/api/me') {
      const origin = request.headers.origin;
      const headers: Record<string, string> =
        weak && typeof origin === 'string'
          ? {
              'access-control-allow-origin': origin,
              'access-control-allow-credentials': 'true',
            }
          : {};
      send(response, 200, 'application/json', '{"name":"northwind"}', headers);
      return;
    }
    if (url.pathname === '/api/feedback' && method === 'POST') {
      state.posts += 1;
      let message: string;
      try {
        const parsed = JSON.parse(body) as { message?: unknown };
        message = typeof parsed.message === 'string' ? parsed.message : '';
      } catch {
        message = '';
      }
      send(
        response,
        200,
        'text/html; charset=utf-8',
        `<html><p>Thanks: ${weak ? message : escapeHtml(message)}</p></html>`
      );
      return;
    }
    if (weak && url.pathname === '/.git/config') {
      send(response, 200, 'text/plain', '[core]\n\trepositoryformatversion = 0\n\tbare = false\n');
      return;
    }
    if (weak && url.pathname === '/.env') {
      send(response, 200, 'text/plain', 'APP_ENV=lab\nEXAMPLE_SETTING=not-a-secret\n');
      return;
    }
    if (url.pathname === '/private') {
      send(response, 401, 'application/json', '{"error":"sign in"}');
      return;
    }
    if (url.pathname === '/moved') {
      send(response, 302, 'text/plain', '', { location: '/login' });
      return;
    }
    if (url.pathname === '/broken') {
      send(response, 500, 'text/plain', 'Internal Server Error');
      return;
    }
    if (url.pathname === '/packed') {
      // Ignores the request for an unencoded body.
      send(response, 200, 'text/html', '\u001f\u008b\u0008packed', { 'content-encoding': 'gzip' });
      return;
    }
    if (url.pathname === '/listing') {
      const links = Array.from(
        { length: 30 },
        (_unused, index) => `<a href="/item/${index + 1}?view=full">Item</a>`
      );
      send(
        response,
        200,
        'text/html; charset=utf-8',
        `<html><body>${links.join('')}
          <a href="/item/77?sort=asc">Sorted</a>
          <a href="/lookup?q=%00&ref=a">Broken value</a>
          <a href="/${'9/'.repeat(999)}">Deep</a>
          <form method="post" action="/account">
            <input type="hidden" name="csrf" value="0f9d2c41b7a84e6c9d3e5f1a2b4c6d8e">
            <input type="password" name="pin" value="4411">
            <input name="display" value="Ada">
          </form>
        </body></html>`
      );
      return;
    }
    if (state.catchAll) {
      send(response, 200, 'text/plain', 'status=ok\nversion=1.2.3\n');
      return;
    }
    send(response, 404, 'text/plain', 'not found');
  };
  const server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => handle(request, response, Buffer.concat(chunks).toString('utf8')));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    log,
    state,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
        database.close();
      }),
  };
}

interface SurfaceSeed {
  readonly location: string;
  readonly method?: string;
  readonly params: readonly { name: string; in: string; tags: string[] }[];
  readonly review_status?: string;
}

const SURFACES: Record<string, SurfaceSeed> = {
  accounts: {
    location: '/api/accounts',
    params: [{ name: 'name', in: 'query', tags: ['string'] }],
  },
  invoices: {
    location: '/api/invoices',
    params: [{ name: 'status', in: 'query', tags: ['string'] }],
  },
  search: { location: '/search', params: [{ name: 'q', in: 'query', tags: ['string'] }] },
  render: { location: '/render', params: [{ name: 'greeting', in: 'query', tags: ['template'] }] },
  files: { location: '/files', params: [{ name: 'name', in: 'query', tags: ['file'] }] },
  go: { location: '/go', params: [{ name: 'next', in: 'query', tags: ['redirect'] }] },
  lookup: { location: '/tools/lookup', params: [{ name: 'host', in: 'query', tags: ['command'] }] },
  me: { location: '/api/me', params: [] },
  feedback: {
    location: '/api/feedback',
    method: 'POST',
    params: [{ name: 'message', in: 'json', tags: ['string'] }],
  },
  private: { location: '/private', params: [{ name: 'x', in: 'query', tags: [] }] },
  moved: { location: '/moved', params: [{ name: 'x', in: 'query', tags: [] }] },
  missing: { location: '/missing', params: [{ name: 'x', in: 'query', tags: [] }] },
  broken: { location: '/broken', params: [{ name: 'x', in: 'query', tags: [] }] },
  packed: { location: '/packed', params: [{ name: 'x', in: 'query', tags: [] }] },
  listing: { location: '/listing', params: [] },
  envfile: { location: '/.env', params: [] },
};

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
  names: readonly (keyof typeof SURFACES)[],
  options: {
    mode?: string;
    acknowledged?: boolean;
    scopes?: { pattern: string; exclude?: boolean }[];
  } = {}
): Promise<{ workflowId: string; surfaces: Record<string, string> }> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic active checks', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Active workflow', 'internal', 'local', ${origin}, 100,
       ${options.acknowledged ?? true}, ${options.mode ?? 'offensive'}, false) returning id`;
  const workflowId = workflow!.id;
  for (const scope of options.scopes ?? [{ pattern: `${origin}/*` }, { pattern: origin }])
    await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
      values (${workflowId}, ${scope.pattern}, ${scope.exclude ?? false})`;
  const surfaces: Record<string, string> = {};
  for (const name of names) {
    const entry = SURFACES[name]!;
    const [row] = await owner<{ id: string }[]>`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, source, review_status)
      values
        (${workflowId}, ${`surface-${randomUUID()}`}, 'route', ${entry.location},
         ${entry.method ?? 'GET'}, 'anyone', ${owner.json(entry.params)}, 'test',
         ${entry.review_status ?? 'not_required'})
      returning id`;
    surfaces[name] = row!.id;
  }
  await planRedteamWorkflow(owner, workflowId);
  await requesterFor(owner, workflowId);
  return { workflowId, surfaces };
}

function job(workflowId: string, input: Record<string, unknown> = {}): Job {
  const requested_by = { account_id: requesters.get(workflowId) ?? UNKNOWN_REQUESTER };
  return {
    payload: {
      text: JSON.stringify({ workflow_id: workflowId, acknowledged: true, requested_by, ...input }),
    },
  } as unknown as Job;
}

function context(db: Sql, signal = new AbortController().signal): JobContext {
  return { db, signal, heartbeat: () => Promise.resolve() };
}

interface Summary {
  requests: number;
  vulnerable: number;
  resisted: number;
  inconclusive: number;
  blocked: number;
  not_run: number;
  skipped: number;
  discovered_surfaces: number;
  discovered_not_storable: number;
  exposed_files_tested: number;
  exposed_file_candidates: number;
  checks_added: number;
  halted: string | null;
  reason?: string;
  results: { check_class: string; verdict: string; technique: string | null; reason: string }[];
  skipped_checks: { reason: string; check_class: string }[];
}

async function runActive(
  scanner: Sql,
  workflowId: string,
  input: Record<string, unknown> = {},
  config: Parameters<typeof redteamActive>[0] = {}
): Promise<Summary> {
  return (await redteamActive(config)(job(workflowId, input), context(scanner))) as Summary;
}

async function checksOf(owner: Sql, workflowId: string) {
  return owner<
    {
      check_class: string;
      status: string;
      review_status: string;
      note: string | null;
      location: string;
    }[]
  >`
    select c.check_class, c.status, c.review_status, c.note, s.location
    from redteam_checks c join redteam_surfaces s on s.id = c.surface_id
    where c.workflow_id = ${workflowId} order by s.location, c.check_class`;
}

const ACTIVE = ['sqli', 'xss', 'ssti', 'path-traversal', 'open-redirect', 'cmdi', 'exposure'];
const EVERY = ['accounts', 'invoices', 'search', 'render', 'files', 'go', 'lookup', 'me'] as const;
/** The weakness each lab surface carries, as `location check_class`. */
const PLANTED = [
  '/api/accounts sqli',
  '/api/invoices sqli',
  '/api/me exposure',
  '/files path-traversal',
  '/go open-redirect',
  '/render ssti',
  '/search xss',
  '/tools/lookup cmdi',
];

describe('active red-team checks', () => {
  it('proves every planted weakness, files nothing itself and stays inside its guard rails', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, EVERY, {
          scopes: [
            { pattern: `${app.origin}/*` },
            { pattern: app.origin },
            { pattern: `${app.origin}/admin/*`, exclude: true },
          ],
        });
        const summary = await runActive(scanner, workflowId, { max_requests: 600 });
        expect(summary.halted).toBeNull();
        expect(summary.requests).toBe(app.log.length);
        expect(summary.requests).toBeLessThanOrEqual(600);
        const checks = await checksOf(owner, workflowId);
        const pending = checks
          .filter((check) => check.review_status === 'pending')
          .map((check) => `${check.location} ${check.check_class}`);
        expect(pending.sort()).toEqual(PLANTED);
        // A candidate never changes the check status; only an accepted review makes a finding.
        expect(checks.filter((check) => check.status === 'finding')).toEqual([]);
        const findings = await owner<
          {
            title: string;
            review_status: string;
            finding_id: string | null;
            confidence: string;
            reproduction: string;
          }[]
        >`select title, review_status, finding_id, confidence, reproduction
          from redteam_findings where workflow_id = ${workflowId} order by title`;
        // Two more come from the sweep of well-known sensitive paths that no surface maps.
        expect(findings).toHaveLength(PLANTED.length + 2);
        expect(summary).toMatchObject({ exposed_files_tested: 20, exposed_file_candidates: 2 });
        const unmapped = await owner<
          { title: string; severity: string; surface_id: string | null }[]
        >`
          select title, severity, surface_id from redteam_findings
          where workflow_id = ${workflowId} and check_id is null order by title`;
        expect(unmapped).toEqual([
          { title: 'Environment file exposed at GET /.env', severity: 'high', surface_id: null },
          {
            title: 'Git repository configuration exposed at GET /.git/config',
            severity: 'medium',
            surface_id: null,
          },
        ]);
        for (const finding of findings) {
          expect(finding.review_status).toBe('pending');
          expect(finding.finding_id).toBeNull();
          expect(finding.reproduction).toContain('panoptes-active-v1');
        }
        expect(findings.map((finding) => finding.title).join('\n')).toContain(
          'SQL injection (boolean differential) in GET /api/invoices (query parameter status)'
        );
        const [filed] = await owner<{ count: number }[]>`
          select count(*)::int as count from findings`;
        expect(filed?.count).toBe(0);
        // Guard rails: nothing destructive, nothing excluded, nothing off the selected origin.
        expect(app.state).toMatchObject({ posts: 0, canary: 0 });
        expect(app.log.every((entry) => entry.method === 'GET')).toBe(true);
        const sent = app.log.map((entry) => decodeURIComponent(entry.query)).join('\n');
        expect(/ OR |UNION|DROP|WAITFOR|BENCHMARK|;\s*(rm|curl|wget)/i.test(sent)).toBe(false);
        // A wait is asked for only where a database runs it once for the statement, or as a
        // bare sleep of a shell.
        const waits = /\(SELECT\(SLEEP\([0-9.]+\)\)\)|FROM PG_SLEEP\([0-9.]+\)|sleep [0-9.]+/g;
        expect(sent).toMatch(waits);
        expect(/sleep/i.test(sent.replace(waits, ''))).toBe(false);
        // Evidence holds metadata and digests, never a response body.
        const evidence = await owner<
          { summary: string; response_meta: unknown; request_meta: unknown }[]
        >`
          select summary, response_meta, request_meta from redteam_evidence
          where workflow_id = ${workflowId}`;
        const stored = JSON.stringify(evidence);
        expect(stored).not.toContain('root:x:0:0');
        expect(stored).not.toContain('SQLITE_ERROR');
        expect(stored).not.toContain('not-a-secret');
        expect(stored).toContain('body_sha256');
        expect(evidence.some((row) => row.summary.startsWith('Active checks run:'))).toBe(true);
        // The unmapped endpoint is offered for review; excluded and foreign links are not.
        const discovered = await owner<
          { location: string; method: string; review_status: string; params: unknown }[]
        >`
          select location, method, review_status, params from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'active-discovery' order by location`;
        expect(discovered).toEqual([
          {
            location: '/api/feedback',
            method: 'POST',
            review_status: 'pending',
            params: [{ name: 'message', in: 'form', tags: ['example:hi'] }],
          },
          {
            location: '/reports/summary',
            method: 'GET',
            review_status: 'pending',
            params: [{ name: 'year', in: 'query', tags: ['example:2026'] }],
          },
        ]);
        expect(summary.discovered_surfaces).toBe(2);
      } finally {
        await app.close();
      }
    }));

  it('reports no weakness on the fixed target and passes only what it fully tested', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, EVERY);
        const summary = await runActive(scanner, workflowId, { max_requests: 800 });
        expect(summary.vulnerable).toBe(0);
        expect(summary.halted).toBeNull();
        expect(summary).toMatchObject({ exposed_files_tested: 20, exposed_file_candidates: 0 });
        const [candidates] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`;
        expect(candidates?.count).toBe(0);
        const checks = (await checksOf(owner, workflowId)).filter((check) =>
          ACTIVE.includes(check.check_class)
        );
        expect(checks.every((check) => check.review_status === 'not_required')).toBe(true);
        for (const check of checks.filter((entry) => entry.status === 'pass'))
          expect(check.note).toContain('not an application-wide verdict');
        expect(
          checks
            .filter((check) => PLANTED.includes(`${check.location} ${check.check_class}`))
            .map((check) => check.status)
        ).toEqual(PLANTED.map(() => 'pass'));
      } finally {
        await app.close();
      }
    }));

  it('needs a value the application really uses to prove a blind injection', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        // Without the start page no link supplies status=open, so the baseline returns no rows
        // and an AND condition cannot narrow it. That must stay a non-finding, never a guess.
        const { workflowId } = await seed(owner, app.origin, ['invoices'], {
          scopes: [{ pattern: `${app.origin}/api/*` }],
        });
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(summary.vulnerable).toBe(0);
        expect(app.log.some((entry) => entry.path === '/')).toBe(false);
        const open = await seed(owner, app.origin, ['invoices']);
        const proven = await runActive(scanner, open.workflowId, { check_classes: ['sqli'] });
        expect(proven.results).toMatchObject([
          { check_class: 'sqli', verdict: 'vulnerable', technique: 'sqli-boolean' },
        ]);
      } finally {
        await app.close();
      }
    }));

  it('sends write methods only on request and never a DELETE', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, ['feedback']);
        const refused = await runActive(scanner, workflowId);
        expect(refused.requests).toBe(0);
        expect(refused.skipped_checks.map((entry) => entry.reason)).toContain(
          'A write-method surface needs the include_mutating option.'
        );
        expect(app.state.posts).toBe(0);
        const allowed = await runActive(scanner, workflowId, {
          include_mutating: true,
          check_classes: ['xss'],
        });
        expect(allowed.results).toMatchObject([{ check_class: 'xss', verdict: 'vulnerable' }]);
        expect(app.state.posts).toBeGreaterThan(0);
        expect(app.log.some((entry) => entry.method === 'DELETE')).toBe(false);
        await owner`update redteam_surfaces set method = 'DELETE' where workflow_id = ${workflowId}`;
        await owner`update redteam_checks set review_status = 'not_required' where workflow_id = ${workflowId}`;
        const before = app.log.length;
        const never = await runActive(scanner, workflowId, { include_mutating: true });
        expect(never.skipped_checks.map((entry) => entry.reason)).toContain(
          'DELETE surfaces are never tested automatically.'
        );
        expect(app.log.length).toBe(before);
      } finally {
        await app.close();
      }
    }));

  it('stops at the request budget and never passes a check it did not finish', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, EVERY);
        const summary = await runActive(scanner, workflowId, { max_requests: 14 });
        expect(summary.requests).toBeLessThanOrEqual(14);
        expect(app.log.length).toBe(summary.requests);
        expect(summary.halted).toBe('The request budget of this run is used up.');
        expect(summary.not_run).toBeGreaterThan(0);
        const checks = (await checksOf(owner, workflowId)).filter((check) =>
          ACTIVE.includes(check.check_class)
        );
        expect(checks.filter((check) => check.status === 'pass').length).toBe(summary.resisted);
        expect(checks.filter((check) => check.status === 'pass').length).toBeLessThan(
          checks.length
        );
      } finally {
        await app.close();
      }
    }));

  it('sends nothing more once consent is withdrawn or the mode changes', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, EVERY);
        let sent = 0;
        const { activeRequest } = await import('./active-transport.js');
        const request: ActiveRequest = async (options) => {
          sent += 1;
          const response = await activeRequest(options);
          if (sent === 5)
            await owner`update redteam_workflows set write_acknowledged = false where id = ${workflowId}`;
          return response;
        };
        const summary = await runActive(scanner, workflowId, {}, { request });
        expect(sent).toBe(5);
        expect(app.log.length).toBe(5);
        expect(summary.halted).toBe('The workflow consent, mode or target changed.');
        expect(summary.discovered_surfaces).toBe(0);
        const before = app.log.length;
        expect((await runActive(scanner, workflowId)).reason).toBe('write_not_acknowledged');
        await owner`update redteam_workflows set write_acknowledged = true, execution_mode = 'hybrid'
          where id = ${workflowId}`;
        expect((await runActive(scanner, workflowId)).reason).toBe('not_offensive');
        expect(app.log.length).toBe(before);
      } finally {
        await app.close();
      }
    }));

  it('never requests an excluded path and blocks a payload that would leave the scope', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, ['files', 'search'], {
          scopes: [
            { pattern: `${app.origin}/*` },
            { pattern: app.origin },
            { pattern: `${app.origin}/search`, exclude: true },
          ],
        });
        const summary = await runActive(scanner, workflowId);
        expect(app.log.some((entry) => entry.path === '/search')).toBe(false);
        const search = summary.results.filter((entry) => entry.reason.includes('scope'));
        expect(search.length).toBeGreaterThan(0);
        for (const entry of search) expect(entry.verdict).toBe('blocked');
        const checks = await checksOf(owner, workflowId);
        expect(
          checks.filter((check) => check.location === '/search' && check.status === 'pass')
        ).toEqual([]);
      } finally {
        await app.close();
      }
    }));

  it('does not duplicate a candidate, and re-raises a rejected one only on a recheck', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, ['accounts']);
        const count = async (): Promise<number> =>
          (
            await owner<{ count: number }[]>`
              select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`
          )[0]!.count;
        await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(await count()).toBe(1);
        // A pending review holds the check back, so a second run leaves it alone.
        const second = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(second.requests).toBe(0);
        expect(await count()).toBe(1);
        // A reviewer rejects the candidate, which releases the check.
        await owner`update redteam_findings set review_status = 'rejected' where workflow_id = ${workflowId}`;
        await owner`update redteam_checks set review_status = 'not_required' where workflow_id = ${workflowId}`;
        const review = async (): Promise<{ status: string; review_status: string; note: string }> =>
          (
            await owner<{ status: string; review_status: string; note: string }[]>`
              select status, review_status, note from redteam_checks
              where workflow_id = ${workflowId} and check_class = 'sqli'`
          )[0]!;
        // The weakness is proven again. There is nothing new to review, so the check is not
        // held back as pending for a candidate that was already decided.
        const again = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(await count()).toBe(1);
        expect(again.vulnerable).toBe(1);
        expect(again.results[0]?.reason).toContain('already decided in review');
        expect(await review()).toMatchObject({ review_status: 'not_required' });
        expect((await review()).note).toMatch(/^Still reproduces: .*\(rejected in review\)/);
        // A recheck asks for a new review of what was rejected.
        await runActive(scanner, workflowId, { check_classes: ['sqli'], recheck: true });
        expect(await count()).toBe(2);
        expect(await review()).toMatchObject({ review_status: 'pending' });
        // An accepted candidate that still reproduces keeps its accepted review and its finding.
        await owner`update redteam_findings set review_status = 'accepted'
          where workflow_id = ${workflowId} and review_status = 'pending'`;
        await owner`update redteam_checks set status = 'finding', review_status = 'accepted'
          where workflow_id = ${workflowId} and check_class = 'sqli'`;
        await runActive(scanner, workflowId, { check_classes: ['sqli'], recheck: true });
        expect(await count()).toBe(2);
        expect(await review()).toMatchObject({ status: 'finding', review_status: 'accepted' });
        expect((await review()).note).toMatch(/^Still reproduces: .*\(accepted in review\)/);
      } finally {
        await app.close();
      }
    }));

  it('keeps a decision a person made while the run was busy', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, ['search']);
        const { activeRequest } = await import('./active-transport.js');
        let sent = 0;
        const request: ActiveRequest = async (options) => {
          sent += 1;
          if (sent === 4)
            await owner`update redteam_checks set status = 'blocked', note = 'Held by a reviewer.'
              where workflow_id = ${workflowId} and check_class = 'xss'`;
          return activeRequest(options);
        };
        await runActive(scanner, workflowId, { check_classes: ['xss'] }, { request });
        const [check] = (await checksOf(owner, workflowId)).filter(
          (entry) => entry.check_class === 'xss'
        );
        expect(check).toMatchObject({ status: 'blocked', note: 'Held by a reviewer.' });
      } finally {
        await app.close();
      }
    }));

  it('blocks, with a reason, a surface that needs credentials it was not given', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const { workflowId } = await seed(owner, app.origin, ['private']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(summary.results).toMatchObject([
          {
            verdict: 'blocked',
            reason: 'The surface answered HTTP 401 without credentials; select a test principal.',
          },
        ]);
        const [check] = (await checksOf(owner, workflowId)).filter(
          (entry) => entry.check_class === 'sqli'
        );
        expect(check?.status).toBe('blocked');
      } finally {
        await app.close();
      }
    }));

  it('attaches a sealed principal only over HTTPS and never stores its value', () =>
    withScannerTestDb(async (scanner, owner) => {
      const directory = await mkdtemp(join(tmpdir(), 'redteam-active-key-'));
      const key = Buffer.alloc(32, 9);
      const file = join(directory, 'host-key');
      await writeFile(file, key, { mode: 0o400 });
      const env = { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: file };
      const secret = 'Bearer synthetic-active-principal';
      const add = async (workflowId: string): Promise<string> => {
        const sealed = sealOpaqueSecret(`redteam-principal:${workflowId}:alice`, secret, key);
        const [row] = await owner<{ id: string }[]>`
          insert into redteam_principals
            (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
             authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values
            (${workflowId}, 'alice', 'user', 'northwind', ${sealed.iv}, ${sealed.ciphertext},
             ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint}) returning id`;
        return row!.id;
      };
      const app = await startApp('vulnerable');
      try {
        const plain = await seed(owner, app.origin, ['accounts']);
        const refused = await runActive(
          scanner,
          plain.workflowId,
          { principal_id: await add(plain.workflowId) },
          { env }
        );
        expect(refused.halted).toBe('Principal authorization requires HTTPS.');
        expect(app.log).toEqual([]);
        const secure = await seed(owner, 'https://range.example.test', ['accounts'], {
          scopes: [{ pattern: 'range.example.test' }],
        });
        // A second origin in scope that someone else hosts: it is tested, without the principal.
        await owner`insert into redteam_scope_rules (workflow_id, pattern)
          values (${secure.workflowId}, 'files.example.test')`;
        await owner`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${secure.workflowId}, ${`surface-${randomUUID()}`}, 'route',
            'https://files.example.test/api/accounts', 'GET', 'anyone',
            ${owner.json([{ name: 'name', in: 'query', tags: ['string'] }])}, 'test')`;
        // A third origin in scope that wants credentials of its own.
        await owner`insert into redteam_scope_rules (workflow_id, pattern)
          values (${secure.workflowId}, 'locked.example.test')`;
        await owner`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, params, source)
          values (${secure.workflowId}, ${`surface-${randomUUID()}`}, 'route',
            'https://locked.example.test/api/accounts', 'GET', 'anyone',
            ${owner.json([{ name: 'name', in: 'query', tags: ['string'] }])}, 'test')`;
        await planRedteamWorkflow(owner, secure.workflowId);
        const seen: (string | undefined)[] = [];
        const elsewhere: (string | undefined)[] = [];
        const request: ActiveRequest = (options) => {
          (options.url.host === 'range.example.test' ? seen : elsewhere).push(
            options.authorization
          );
          if (options.url.host === 'locked.example.test')
            return Promise.resolve({
              status: 401,
              headers: { 'content-type': 'application/json' },
              body: '{"error":"sign in"}',
              truncated: false,
              body_bytes: 19,
              body_sha256: 'b'.repeat(64),
            });
          // One unbalanced quote breaks the statement; a balanced pair does not.
          const broken = (options.url.search.split('%27').length - 1) % 2 === 1;
          return Promise.resolve({
            status: broken ? 500 : 200,
            headers: { 'content-type': 'application/json' },
            body: broken ? 'SQLITE_ERROR: unrecognized token' : '[]',
            truncated: false,
            body_bytes: 2,
            body_sha256: 'a'.repeat(64),
          });
        };
        const summary = await runActive(
          scanner,
          secure.workflowId,
          { principal_id: await add(secure.workflowId), check_classes: ['sqli'] },
          {
            env,
            request,
            resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
          }
        );
        expect(summary.vulnerable).toBe(2);
        expect(seen.length).toBeGreaterThan(0);
        expect(seen.every((value) => value === secret)).toBe(true);
        expect(elsewhere.length).toBeGreaterThan(0);
        expect(elsewhere.every((value) => value === undefined)).toBe(true);
        const stored = JSON.stringify(
          await owner`select * from redteam_evidence where workflow_id = ${secure.workflowId}`
        );
        expect(stored).not.toContain('synthetic-active-principal');
        expect(stored).toContain('"principal":"alice"');
        const findings = await owner<{ reproduction: string }[]>`
          select reproduction from redteam_findings where workflow_id = ${secure.workflowId}`;
        expect(
          findings.some((entry) =>
            entry.reproduction.includes('Sent with the selected test principal.')
          )
        ).toBe(true);
        expect(JSON.stringify(findings)).not.toContain('synthetic-active-principal');
        // The candidate of the other origin says what was true there: no principal was sent.
        expect(
          findings.some((entry) => entry.reproduction.includes('Sent without credentials.'))
        ).toBe(true);
        // So does the reason of the origin that refused: it refused a request without
        // credentials, not the principal, which it never saw.
        expect(summary.results.filter((entry) => entry.verdict === 'blocked')).toMatchObject([
          {
            reason:
              'The surface answered HTTP 401 without credentials. The selected test principal is sent only to the origin of the base URL.',
          },
        ]);
        // A principal has one home: the workflow's base URL. Without one it is not used at all.
        const homeless = await seed(owner, 'https://range.example.test', ['accounts'], {
          scopes: [{ pattern: 'range.example.test' }],
        });
        await owner`update redteam_workflows set base_url = null where id = ${homeless.workflowId}`;
        await expect(
          runActive(
            scanner,
            homeless.workflowId,
            { principal_id: await add(homeless.workflowId) },
            { env, request }
          )
        ).rejects.toThrow('a principal needs a workflow base URL');
      } finally {
        await app.close();
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('stores no observed secret, marks a page that shows the signal, and repeats the benign request as it was', () =>
    withScannerTestDb(async (scanner, owner) => {
      const origin = 'https://range.example.test';
      const { workflowId } = await seed(owner, origin, ['accounts', 'invoices'], {
        scopes: [{ pattern: 'range.example.test' }],
      });
      // A write endpoint with a numeric value in a JSON body.
      await owner`
        insert into redteam_surfaces
          (workflow_id, dedupe_key, kind, location, method, reach, params, source)
        values (${workflowId}, ${`surface-${randomUUID()}`}, 'route', '/api/ledger', 'POST',
          'anyone', ${owner.json([{ name: 'id', in: 'json', tags: ['example:7'] }])}, 'test')`;
      await planRedteamWorkflow(owner, workflowId);
      const token = 'T0kenValue1234567890abcdef';
      const sqlite = 'SQLITE_ERROR: unrecognized token';
      const bodies: string[] = [];
      const answer = (body: string, status = 200, type = 'application/json') =>
        Promise.resolve({
          status,
          headers: { 'content-type': type },
          body,
          truncated: false,
          body_bytes: body.length,
          body_sha256: createHash('sha256').update(body).digest('hex'),
        });
      const request: ActiveRequest = (options) => {
        const path = options.url.pathname;
        // The start page carries a hidden field for the accounts search, as a sign-in or a
        // saved filter would.
        if (path === '/')
          return answer(
            `<html><body><form action="/api/accounts" method="get"><input type="hidden" name="name" value="${token}"><button>Go</button></form></body></html>`,
            200,
            'text/html; charset=utf-8'
          );
        if (path === '/api/accounts') {
          const quotes = (options.url.searchParams.get('name') ?? '').split("'").length - 1;
          return quotes % 2 === 1 ? answer(sqlite, 500) : answer('[]');
        }
        // This page shows database error text whatever the request says.
        if (path === '/api/invoices') return answer(`Example of an error: ${sqlite}`);
        if (path === '/api/ledger') {
          const body = Buffer.from(options.body ?? '').toString('utf8');
          bodies.push(body);
          const id = (JSON.parse(body) as { id: unknown }).id;
          if (typeof id === 'number') return answer('[{"id":7,"name":"ledger"}]');
          const condition = /^7 AND (\d+)=(\d+)$/.exec(String(id));
          return answer(
            condition !== null && condition[1] !== condition[2]
              ? '[]'
              : '[{"id":7,"name":"ledger"}]'
          );
        }
        return answer('not found', 404);
      };
      const summary = await runActive(
        scanner,
        workflowId,
        { check_classes: ['sqli'], include_mutating: true },
        { request, resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]) }
      );
      expect(summary.vulnerable).toBe(2);
      // The hidden value was the benign value of the tested parameter. It is in no stored row.
      const findings = await owner<{ title: string; reproduction: string }[]>`
        select title, reproduction from redteam_findings where workflow_id = ${workflowId}
        order by title`;
      expect(findings.length).toBe(2);
      const accounts = findings.find((entry) => entry.title.includes('/api/accounts'));
      expect(findings.some((entry) => entry.title.includes('/api/ledger'))).toBe(true);
      expect(accounts?.reproduction).toContain('<observed value>');
      // Whole rows, every column: the candidates, the evidence, the checks and the surfaces.
      const stored = JSON.stringify([
        await owner`select * from redteam_findings where workflow_id = ${workflowId}`,
        await owner`select * from redteam_evidence where workflow_id = ${workflowId}`,
        await owner`select * from redteam_checks where workflow_id = ${workflowId}`,
        await owner`select * from redteam_surfaces where workflow_id = ${workflowId}`,
      ]);
      expect(stored).not.toContain(token);
      // The page that shows error text anyway stays open, and its note says so in the fixed
      // words that the template lane reads.
      const checks = await checksOf(owner, workflowId);
      const shown = checks.find(
        (entry) => entry.location === '/api/invoices' && entry.check_class === 'sqli'
      );
      expect(shown?.status).toBe('todo');
      expect(shown?.note).toContain('Active check needs review.');
      expect(shown?.note).toContain(
        'The benign answer shows the signal of this class without any payload.'
      );
      expect(
        checks.filter(
          (entry) =>
            entry.location !== '/api/invoices' && (entry.note ?? '').includes('benign answer')
        )
      ).toEqual([]);
      // The benign repeat after the boolean pairs is the baseline request itself: the number
      // stays a number. Sent as text it would be another request, and could be another answer.
      expect(bodies.filter((body) => body === '{"id":7}').length).toBeGreaterThanOrEqual(3);
      expect(bodies).not.toContain('{"id":"7"}');
      expect(bodies.at(-1)).toBe('{"id":7}');
    }));

  it('takes only a complete answer of the application as the control for an exposed file', () =>
    withScannerTestDb(async (scanner, owner) => {
      const origin = 'https://range.example.test';
      const answer = (body: string, status = 200) =>
        Promise.resolve({
          status,
          headers: { 'content-type': 'text/plain' },
          body,
          truncated: false,
          body_bytes: body.length,
          body_sha256: createHash('sha256').update(body).digest('hex'),
        });
      // One exposed file that a surface maps and one that only the sweep asks for.
      const served = (control: number): ActiveRequest => {
        return (options) => {
          const path = options.url.pathname;
          if (path === '/.env') return answer('APP_ENV=lab\nAPP_NAME=Northwind Ledger\n');
          if (path === '/.git/config')
            return answer('[core]\n\trepositoryformatversion = 0\n\tbare = false\n');
          if (path.startsWith('/.panoptes-control-'))
            return answer(control === 404 ? 'not found' : 'try later', control);
          return answer('not found', 404);
        };
      };
      const run = async (control: number) => {
        const { workflowId } = await seed(owner, origin, ['envfile'], {
          scopes: [{ pattern: 'range.example.test' }],
        });
        const summary = await runActive(
          scanner,
          workflowId,
          { check_classes: ['exposure'] },
          {
            request: served(control),
            resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
          }
        );
        const [candidates] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`;
        const undecided = await owner<{ summary: string }[]>`
          select summary from redteam_evidence
          where workflow_id = ${workflowId} and summary like '%does not rule out a catch-all answer%'`;
        return { summary, candidates: candidates?.count ?? 0, undecided: undecided.length };
      };
      // A throttled or refused control says nothing about a path that cannot exist: neither
      // the mapped file nor the swept one becomes a candidate.
      for (const control of [429, 503, 403]) {
        const held = await run(control);
        expect(held.candidates, String(control)).toBe(0);
        expect(held.summary.vulnerable, String(control)).toBe(0);
        expect(held.undecided, String(control)).toBe(2);
        expect(held.summary.results[0]?.reason).toContain(`was turned away with HTTP ${control}`);
      }
      // A plain "not found" is a usable answer, and both files are proven.
      const proven = await run(404);
      expect(proven.candidates).toBe(2);
      expect(proven.undecided).toBe(0);
    }));

  it('refuses a private address that no scope rule names', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner, 'https://internal.example.test', ['accounts'], {
        scopes: [{ pattern: 'internal.example.test' }],
      });
      let sent = 0;
      const summary = await runActive(
        scanner,
        workflowId,
        {},
        {
          request: () => {
            sent += 1;
            return Promise.reject(new Error('must not be reached'));
          },
          resolve: () => Promise.resolve([{ address: '10.0.0.7', family: 4 }]),
        }
      );
      expect(sent).toBe(0);
      expect(summary.requests).toBe(0);
      expect(summary.results.every((entry) => entry.verdict === 'blocked')).toBe(true);
      expect(summary.results[0]?.reason).toBe('DNS or private-address policy refused the target.');
    }));

  it('reports no exposed file on a target that answers every path with the same page', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner, 'https://shell.example.test', ['me'], {
        scopes: [{ pattern: 'shell.example.test' }],
      });
      const paths: string[] = [];
      const request: ActiveRequest = (options) => {
        paths.push(options.url.pathname);
        return Promise.resolve({
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
          body: '<!doctype html><html><div id="app">[core] repositoryformatversion APP_ENV=x</div></html>',
          truncated: false,
          body_bytes: 80,
          body_sha256: 'b'.repeat(64),
        });
      };
      const summary = await runActive(
        scanner,
        workflowId,
        { check_classes: ['exposure'] },
        { request, resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]) }
      );
      expect(summary).toMatchObject({ exposed_files_tested: 20, exposed_file_candidates: 0 });
      expect(paths).toContain('/.git/config');
      expect(paths).toContain('/.env');
      const [candidates] = await owner<{ count: number }[]>`
        select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`;
      expect(candidates?.count).toBe(0);
    }));

  it('keeps the sensitive-path sweep inside the selected surfaces and the engagement rules', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const swept = (): number =>
          app.log.filter((entry) => entry.path === '/.git/config' || entry.path === '/.env').length;
        const selected = await seed(owner, app.origin, ['me']);
        const restricted = await runActive(scanner, selected.workflowId, {
          surface_ids: [selected.surfaces.me],
        });
        expect(restricted).toMatchObject({ exposed_files_tested: 0, exposed_file_candidates: 0 });
        expect(swept()).toBe(0);
        const ruled = await seed(owner, app.origin, ['accounts']);
        await owner`update redteam_workflows set forbidden_classes = array['exposure']
          where id = ${ruled.workflowId}`;
        const forbidden = await runActive(scanner, ruled.workflowId);
        expect(forbidden).toMatchObject({ exposed_files_tested: 0, exposed_file_candidates: 0 });
        expect(swept()).toBe(0);
        // The rule is read again for each path: forbidding the class mid-sweep ends it there.
        const late = await seed(owner, app.origin, ['accounts']);
        const { activeRequest } = await import('./active-transport.js');
        const request: ActiveRequest = async (options) => {
          if (options.url.pathname === '/.git/config')
            await owner`update redteam_workflows set forbidden_classes = array['exposure']
              where id = ${late.workflowId}`;
          return activeRequest(options);
        };
        const stopped = await runActive(scanner, late.workflowId, {}, { request });
        expect(stopped.exposed_files_tested).toBe(1);
        expect(app.log.filter((entry) => entry.path === '/.env')).toEqual([]);
      } finally {
        await app.close();
      }
    }));

  it('adds the checks full coverage needs and only the planned ones in ledger coverage', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        // The parameter is called `host` and carries no hint, so the planner derives no
        // command-injection check for it.
        const { workflowId, surfaces } = await seed(owner, app.origin, ['lookup']);
        await owner`update redteam_surfaces set params = ${owner.json([{ name: 'host', in: 'query', tags: [] }])}
          where id = ${surfaces.lookup!}`;
        await owner`delete from redteam_checks where workflow_id = ${workflowId} and check_class = 'cmdi'`;
        const ledger = await runActive(scanner, workflowId, {
          coverage: 'ledger',
          check_classes: ['cmdi'],
        });
        expect(ledger).toMatchObject({ checks_added: 0, requests: 0, vulnerable: 0 });
        const full = await runActive(scanner, workflowId, { check_classes: ['cmdi'] });
        expect(full).toMatchObject({ checks_added: 1, vulnerable: 1 });
        expect(full.results).toMatchObject([{ check_class: 'cmdi', technique: 'cmdi-arithmetic' }]);
        const [added] = await owner<
          { rationale: string; risk_score: number; auto_probe: string }[]
        >`
          select rationale, risk_score, auto_probe from redteam_checks
          where workflow_id = ${workflowId} and check_class = 'cmdi'`;
        expect(added).toEqual({
          rationale: 'cmdi: full active coverage of route anyone GET',
          risk_score: 64,
          auto_probe: 'none',
        });
      } finally {
        await app.close();
      }
    }));

  it('never passes a check whose benign request did not reach a working handler', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, [
          'moved',
          'missing',
          'broken',
          'packed',
          'search',
        ]);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli', 'xss'] });
        expect(summary.vulnerable).toBe(0);
        // Only the surface with a working handler is judged.
        expect(summary.resisted).toBe(2);
        const checks = await owner<{ location: string; status: string; note: string }[]>`
          select s.location, c.status, c.note from redteam_checks c
          join redteam_surfaces s on s.id = c.surface_id
          where c.workflow_id = ${workflowId} and c.check_class in ('sqli', 'xss')
          order by s.location, c.check_class`;
        const by = (location: string): { status: string; note: string }[] =>
          checks.filter((check) => check.location === location);
        for (const [location, text] of [
          ['/moved', 'The benign request was answered with HTTP 302.'],
          ['/missing', 'The benign request was answered with HTTP 404.'],
          ['/broken', 'The benign request was answered with HTTP 500.'],
          ['/packed', 'answers in a content encoding although none was requested'],
        ] as const) {
          expect(by(location).length, location).toBe(2);
          for (const check of by(location)) {
            expect(check.status, location).toBe('blocked');
            expect(check.note, location).toContain(text);
          }
          // The surface was asked twice in all: a blocked surface is not asked again per class.
          expect(app.log.filter((entry) => entry.path === location).length, location).toBe(2);
        }
        // The pass of the working handler says what was tested and what the handler answered.
        for (const check of by('/search')) {
          expect(check.status).toBe('pass');
          expect(check.note).toContain('Tested: query "q".');
          expect(check.note).toContain('The benign request was answered with HTTP 200.');
        }
      } finally {
        await app.close();
      }
    }));

  it('stops a check whose class is forbidden while it runs', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, ['search']);
        const { activeRequest } = await import('./active-transport.js');
        let sent = 0;
        const request: ActiveRequest = async (options) => {
          sent += 1;
          // After the start page, the baseline pair and two probes, the class is forbidden.
          if (sent === 6)
            await owner`update redteam_workflows set forbidden_classes = array['sqli']
              where id = ${workflowId}`;
          return activeRequest(options);
        };
        const summary = await runActive(
          scanner,
          workflowId,
          { check_classes: ['sqli'] },
          { request }
        );
        // Nothing of the class was sent after the rule changed, and it decided nothing.
        expect(sent).toBe(6);
        expect(summary.resisted).toBe(0);
        expect(summary.results[0]?.reason).toContain('Excluded by the engagement rules.');
        const [check] = await owner<{ status: string }[]>`
          select status from redteam_checks
          where workflow_id = ${workflowId} and check_class = 'sqli'`;
        expect(check?.status).toBe('todo');
      } finally {
        await app.close();
      }
    }));

  it('halts when the target throttles and passes nothing it could not evaluate', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, ['search', 'render', 'files']);
        app.state.throttleAfter = 5;
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli', 'xss'] });
        expect(summary.halted).toBe(
          'The target throttled the run (HTTP 429 or 503 three times in a row). Lower the workflow request rate and run again.'
        );
        expect(summary.resisted).toBe(0);
        expect(summary.vulnerable).toBe(0);
        // It stopped at the third throttled answer and sent nothing after it.
        expect(app.log.length).toBe(8);
        const [passed] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_checks
          where workflow_id = ${workflowId} and status = 'pass'`;
        expect(passed?.count).toBe(0);
        // A throttle that starts later must not turn the remaining checks into passes either.
        const later = await seed(owner, app.origin, ['search', 'render', 'files']);
        app.state.throttleAfter = app.log.length + 14;
        const second = await runActive(scanner, later.workflowId, {
          check_classes: ['sqli', 'xss'],
        });
        expect(second.halted).toMatch(/^The target throttled the run/);
        const states = await owner<{ status: string; note: string | null }[]>`
          select status, note from redteam_checks
          where workflow_id = ${later.workflowId} and check_class in ('sqli', 'xss')`;
        expect(states.length).toBe(6);
        expect(states.filter((check) => check.status === 'pass').length).toBe(second.resisted);
        expect(second.resisted).toBeLessThan(6);
        for (const check of states.filter((entry) => entry.status === 'pass'))
          expect(check.note).toContain('0 inconclusive, 0 blocked');
      } finally {
        await app.close();
      }
    }));

  it('stores a discovered route once with all its parameters, and survives hostile links', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const { workflowId } = await seed(owner, app.origin, ['listing']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['exposure'] });
        const stored = await owner<{ location: string; method: string; params: unknown }[]>`
          select location, method, params from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'active-discovery'
            and location in ('/account', '/item/{id}', '/lookup') order by location`;
        expect(stored).toEqual([
          {
            location: '/account',
            method: 'POST',
            // A hidden or a password field is known by name; its value is not kept.
            params: [
              { name: 'csrf', in: 'form', tags: [] },
              { name: 'pin', in: 'form', tags: [] },
              { name: 'display', in: 'form', tags: ['example:Ada'] },
            ],
          },
          {
            // Thirty records and a second parameter set are one route with all parameters.
            location: '/item/{id}',
            method: 'GET',
            params: [
              { name: 'id', in: 'path', tags: ['example:1'] },
              { name: 'view', in: 'query', tags: ['example:full'] },
              { name: 'sort', in: 'query', tags: ['example:asc'] },
            ],
          },
          {
            // A NUL in a value costs the example, not the surface or the run.
            location: '/lookup',
            method: 'GET',
            params: [
              { name: 'q', in: 'query', tags: [] },
              { name: 'ref', in: 'query', tags: ['example:a'] },
            ],
          },
        ]);
        // The path that is too long for a surface is counted and left out.
        expect(summary.discovered_not_storable).toBe(1);
        expect(summary.discovered_surfaces).toBeGreaterThanOrEqual(3);
        const [all] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_surfaces
          where workflow_id = ${workflowId} and source = 'active-discovery'`;
        expect(all?.count).toBe(summary.discovered_surfaces);
        expect(JSON.stringify(stored)).not.toContain('0f9d2c41');
        expect(JSON.stringify(stored)).not.toContain('4411');
        // A surface that still waits for review gains the parameters a later run sees.
        await owner`update redteam_surfaces set params = ${owner.json([{ name: 'id', in: 'path', tags: ['example:1'] }])}
          where workflow_id = ${workflowId} and location = '/item/{id}'`;
        const again = await runActive(scanner, workflowId, {
          check_classes: ['exposure'],
          recheck: true,
        });
        expect(again.discovered_surfaces).toBe(0);
        const [item] = await owner<{ params: { name: string }[] }[]>`
          select params from redteam_surfaces
          where workflow_id = ${workflowId} and location = '/item/{id}'`;
        expect(item?.params.map((param) => param.name)).toEqual(['id', 'view', 'sort']);
      } finally {
        await app.close();
      }
    }));

  it('reports no exposed file when a path that cannot exist gets the same kind of answer', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        app.state.catchAll = true;
        const { workflowId } = await seed(owner, app.origin, ['me']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['exposure'] });
        expect(summary.exposed_file_candidates).toBe(0);
        const [candidates] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_findings where workflow_id = ${workflowId}`;
        expect(candidates?.count).toBe(0);
        // The answer has the structure of an environment file, so the reason is on record.
        const notes = await owner<{ summary: string }[]>`
          select summary from redteam_evidence
          where workflow_id = ${workflowId} and summary like '%exposure-file (env-file)%'`;
        expect(notes.map((entry) => entry.summary)).toEqual([
          `Active check exposure-file (env-file) at ${app.origin}/.env: inconclusive. A path that cannot exist is answered with the same kind of content, so this is a catch-all answer and not the file.`,
        ]);
        // The control path is asked once per origin by the sweep, not once per file.
        expect(app.log.filter((entry) => entry.path.startsWith('/.panoptes-control-')).length).toBe(
          1
        );
        // A surface that maps the path is proven by content too, so it asks the same control.
        const mapped = await seed(owner, app.origin, ['envfile']);
        const direct = await runActive(scanner, mapped.workflowId, { check_classes: ['exposure'] });
        expect(direct.vulnerable).toBe(0);
        expect(direct.results).toMatchObject([
          {
            check_class: 'exposure',
            verdict: 'inconclusive',
            reason: expect.stringContaining('catch-all answer') as unknown,
          },
        ]);
        const [filed] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_findings
          where workflow_id = ${mapped.workflowId}`;
        expect(filed?.count).toBe(0);
      } finally {
        await app.close();
      }
    }));

  it('runs again as a stage of an assessment for the surfaces it accepted itself', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const templates = {
          stage: 'templates',
          profiles: ['exposures'],
          include_mutating: false,
          max_requests: 900,
        };
        const queued = async (workflowId: string) =>
          owner<{ kind: string; dedupe_key: string; payload: Record<string, unknown> }[]>`
            select kind, dedupe_key, payload from scan_jobs
            where kind like 'redteam.%' and payload ->> 'workflow_id' = ${workflowId}`;
        const notes = async (workflowId: string): Promise<string[]> =>
          (
            await owner<{ summary: string }[]>`
              select summary from redteam_evidence
              where workflow_id = ${workflowId} and request_meta ->> 'assessment' = 'true'
              order by created_at, id`
          ).map((row) => row.summary);
        // The stage reads pages, finds links that no surface maps, and accepts them when it
        // ends. Nothing has tested them yet, so the stage runs again before the chain moves.
        const first = await seed(owner, app.origin, ['listing']);
        const summary = (await redteamActive()(
          job(first.workflowId, {
            check_classes: ['exposure'],
            max_requests: 300,
            include_timing: false,
            pipeline: { accept_discovered: true, steps: [templates] },
          }),
          context(scanner)
        )) as Summary & { accepted_surfaces: number; next_stage: string | null };
        expect(summary.accepted_surfaces).toBeGreaterThan(0);
        expect(summary.next_stage).toBe('active');
        expect(await queued(first.workflowId)).toEqual([
          {
            kind: 'redteam.active',
            dedupe_key: `redteam:active:${first.workflowId}:round:1`,
            payload: expect.objectContaining({
              coverage: 'full',
              include_mutating: false,
              // The round sends what the stage before it was allowed to send, and no more.
              include_timing: false,
              max_requests: 300,
              // The chain after the stage is unchanged; only the round is counted.
              pipeline: { accept_discovered: true, steps: [templates], active_rounds: 1 },
            }) as unknown,
          },
        ]);
        expect(await notes(first.workflowId)).toEqual([
          `The active stage accepted ${summary.accepted_surfaces} discovered surfaces, as the assessment asked.`,
          `The active stage runs again for the ${summary.accepted_surfaces} surfaces it accepted (round 1 of 2).`,
        ]);
        // After the last round the chain moves on, whatever the stage still found.
        const last = await seed(owner, app.origin, ['listing']);
        const final = (await redteamActive()(
          job(last.workflowId, {
            check_classes: ['exposure'],
            pipeline: { accept_discovered: true, steps: [templates], active_rounds: 2 },
          }),
          context(scanner)
        )) as Summary & { accepted_surfaces: number; next_stage: string | null };
        expect(final.accepted_surfaces).toBeGreaterThan(0);
        expect(final.next_stage).toBe('templates');
        expect((await queued(last.workflowId)).map((row) => row.kind)).toEqual([
          'redteam.templates',
        ]);
        // A route that an earlier run left waiting for review is discovered again. The
        // assessment that accepts what it discovers accepts it too, although it is not new.
        const earlier = await seed(owner, app.origin, ['listing']);
        const standalone = (await redteamActive()(
          job(earlier.workflowId, { check_classes: ['exposure'] }),
          context(scanner)
        )) as Summary & { surfaces_still_pending: number; accepted_surfaces: number };
        expect(standalone.accepted_surfaces).toBe(0);
        expect(standalone.surfaces_still_pending).toBe(standalone.discovered_surfaces);
        expect(standalone.surfaces_still_pending).toBeGreaterThan(0);
        const opted = (await redteamActive()(
          job(earlier.workflowId, {
            check_classes: ['exposure'],
            recheck: true,
            pipeline: { accept_discovered: true, steps: [templates], active_rounds: 2 },
          }),
          context(scanner)
        )) as Summary & {
          surfaces_still_pending: number;
          accepted_surfaces: number;
          rediscovered_pending: number;
        };
        expect(opted.discovered_surfaces).toBe(0);
        expect(opted.rediscovered_pending).toBe(standalone.discovered_surfaces);
        expect(opted.accepted_surfaces).toBe(standalone.discovered_surfaces);
        expect(opted.surfaces_still_pending).toBe(0);
        const [waiting] = await owner<{ count: number }[]>`
          select count(*)::int as count from redteam_surfaces
          where workflow_id = ${earlier.workflowId} and review_status = 'pending'`;
        expect(waiting?.count).toBe(0);
        // Without the opt-in nothing is accepted, so there is nothing to run again for.
        const reviewing = await seed(owner, app.origin, ['listing']);
        const held = (await redteamActive()(
          job(reviewing.workflowId, {
            check_classes: ['exposure'],
            pipeline: { accept_discovered: false, steps: [templates] },
          }),
          context(scanner)
        )) as Summary & { accepted_surfaces: number; next_stage: string | null };
        expect(held).toMatchObject({ accepted_surfaces: 0, next_stage: 'templates' });
        // A stage the target throttled ends the chain: the next stage would only add load.
        const throttled = await seed(owner, app.origin, ['search', 'render']);
        app.state.throttleAfter = app.log.length + 4;
        const stopped = (await redteamActive()(
          job(throttled.workflowId, {
            check_classes: ['sqli'],
            pipeline: { accept_discovered: true, steps: [templates] },
          }),
          context(scanner)
        )) as Summary & { next_stage: string | null };
        expect(stopped.next_stage).toBeNull();
        expect(await queued(throttled.workflowId)).toEqual([]);
        expect(await notes(throttled.workflowId)).toEqual([
          'The assessment ended at the active stage: The target throttled the run (HTTP 429 or 503 three times in a row). Lower the workflow request rate and run again. The templates stage did not run.',
        ]);
      } finally {
        await app.close();
      }
    }));

  it('resolves targets without credentials, fragments or foreign schemes', () => {
    const { resolveTarget } = redteamActiveInternals;
    expect(resolveTarget('/a?b=1', 'https://example.test/base')?.toString()).toBe(
      'https://example.test/a?b=1'
    );
    expect(resolveTarget('https://example.test/a', null)?.hostname).toBe('example.test');
    for (const bad of ['/a#frag', 'https://user:pw@example.test/', 'ftp://example.test/', '/a\0'])
      expect(resolveTarget(bad, 'https://example.test')).toBeNull();
    expect(resolveTarget('/a', null)).toBeNull();
    expect(cryptoActiveRandom.token()).toMatch(/^[a-z][a-z0-9]{7}$/);
    const value = cryptoActiveRandom.int(3, 5);
    expect(value >= 3 && value <= 5).toBe(true);
  });
});
