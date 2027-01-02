import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { planRedteamWorkflow } from '@panoptes/capabilities';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { sealOpaqueSecret } from '@panoptes/models';
import type { JobContext } from '../loop.js';
import { redteamActive } from './active.js';
import type { ActiveRequest } from './active-transport.js';

interface App {
  readonly origin: string;
  readonly log: { path: string; query: string }[];
  /** Requests that the application made for a value it was given. Always to itself. */
  readonly fetched: string[];
  close(): Promise<void>;
}

const START_PAGE = [
  '<html><head><title>Northwind Ledger</title></head><body>',
  '<h1>Northwind Ledger operations console</h1>',
  '<p>Accounts, invoices and the quarter close checklist.</p>',
  '<a href="/tools/preview?url=https://docs.example.com/">Preview a link</a>',
  '</body></html>',
].join('\n');
const NOT_FOUND_PAGE = '<html><body><h1>Not found</h1></body></html>';

/**
 * A synthetic Northwind Ledger target with a link preview that fetches the address it is
 * given. It never opens a connection: an address of its own origin is answered from its own
 * pages in the process, and every other address is unreachable.
 */
async function startApp(
  mode: 'vulnerable' | 'fixed',
  options: { startPage?: 'page' | 'redirect' } = {}
): Promise<App> {
  const weak = mode === 'vulnerable';
  const log: App['log'] = [];
  const fetched: string[] = [];
  let origin = '';
  const send = (response: ServerResponse, status: number, body: string): void => {
    response.writeHead(status, { 'content-type': 'text/html; charset=utf-8' });
    response.end(body);
  };
  const own = (path: string): { status: number; body: string } =>
    path === '/' ? { status: 200, body: START_PAGE } : { status: 404, body: NOT_FOUND_PAGE };
  const frame = (inner: string): string =>
    `<html><body><h1>Link preview</h1><pre>\n${inner}\n</pre></body></html>`;
  const handle = (request: IncomingMessage, response: ServerResponse): void => {
    const url = new URL(request.url ?? '/', 'http://range.invalid');
    log.push({ path: url.pathname, query: decodeURIComponent(url.search) });
    const value = url.searchParams.get('url') ?? url.searchParams.get('next') ?? '';
    if (url.pathname === '/') {
      if (options.startPage === 'redirect') {
        // A start page that sends every visitor somewhere else, here to another host.
        response.writeHead(302, { location: 'https://elsewhere.example.test/welcome' });
        response.end();
        return;
      }
      send(response, 200, START_PAGE);
      return;
    }
    if (url.pathname === '/tools/preview') {
      const target = URL.canParse(value) ? new URL(value) : null;
      if (target === null) {
        send(response, 400, frame('Not an address.'));
        return;
      }
      if (!weak) {
        // Fixed: only the documentation host is previewed, and nothing is fetched here.
        if (target.origin !== 'https://docs.example.com') {
          send(response, 400, frame('This host is not on the preview list.'));
          return;
        }
        send(response, 200, frame('Northwind Ledger documentation.'));
        return;
      }
      if (target.origin !== origin) {
        send(
          response,
          200,
          frame(
            target.hostname === 'docs.example.com'
              ? 'Northwind Ledger documentation.'
              : 'The address did not answer.'
          )
        );
        return;
      }
      fetched.push(`${target.pathname}${target.search}`);
      send(response, 200, frame(own(target.pathname).body));
      return;
    }
    if (url.pathname === '/tools/link') {
      // Shows the address back and fetches nothing.
      send(response, 200, frame(`You asked for ${value.replace(/[<>&"]/g, '')}`));
      return;
    }
    if (url.pathname === '/portal') {
      // Shows the start page whatever it is asked for.
      send(response, 200, frame(START_PAGE));
      return;
    }
    send(response, 404, NOT_FOUND_PAGE);
  };
  const server = createServer(handle);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  origin = `http://127.0.0.1:${port}`;
  return {
    origin,
    log,
    fetched,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

const SURFACES = {
  preview: { location: '/tools/preview', param: 'url', example: 'https://docs.example.com/' },
  link: { location: '/tools/link', param: 'url', example: 'https://docs.example.com/' },
  portal: { location: '/portal', param: 'next', example: 'https://docs.example.com/' },
} as const;

const requesters = new Map<string, string>();

async function seed(
  owner: Sql,
  origin: string,
  names: readonly (keyof typeof SURFACES)[]
): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic request forgery checks', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Request forgery workflow', 'internal', 'local', ${origin}, 100, true,
       'offensive', false) returning id`;
  const workflowId = workflow!.id;
  for (const pattern of [`${origin}/*`, origin])
    await owner`insert into redteam_scope_rules (workflow_id, pattern, exclude)
      values (${workflowId}, ${pattern}, false)`;
  for (const name of names) {
    const entry = SURFACES[name];
    const params = [
      { name: entry.param, in: 'query', tags: ['string', `example:${entry.example}`] },
    ];
    await owner`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, source, review_status)
      values
        (${workflowId}, ${`surface-${randomUUID()}`}, 'route', ${entry.location}, 'GET',
         'anyone', ${owner.json(params)}, 'test', 'not_required')`;
  }
  await planRedteamWorkflow(owner, workflowId);
  const [account] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
  requesters.set(workflowId, account!.id);
  return workflowId;
}

interface Summary {
  requests: number;
  vulnerable: number;
  halted: string | null;
  results: { check_class: string; verdict: string; technique: string | null; reason: string }[];
}

async function runActive(
  scanner: Sql,
  workflowId: string,
  input: Record<string, unknown> = {},
  config: Parameters<typeof redteamActive>[0] = {}
): Promise<Summary> {
  const job = {
    payload: {
      text: JSON.stringify({
        workflow_id: workflowId,
        acknowledged: true,
        requested_by: { account_id: requesters.get(workflowId) },
        discover: false,
        max_requests: 600,
        ...input,
      }),
    },
  } as unknown as Job;
  const context: JobContext = {
    db: scanner,
    signal: new AbortController().signal,
    heartbeat: () => Promise.resolve(),
  };
  return (await redteamActive(config)(job, context)) as Summary;
}

/** The request forgery checks of the workflow, by surface location. */
async function ssrfChecks(owner: Sql, workflowId: string) {
  const rows = await owner<
    { location: string; status: string; review_status: string; note: string }[]
  >`
    select s.location, c.status, c.review_status, coalesce(c.note, '') as note
    from redteam_checks c join redteam_surfaces s on s.id = c.surface_id
    where c.workflow_id = ${workflowId} and c.check_class = 'ssrf' order by s.location`;
  return new Map(rows.map((row) => [row.location, row]));
}

describe('active checks for a request that the target makes itself', () => {
  it("proves a fetch of the target's own start page and nothing on a page that only shows the address", () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const workflowId = await seed(owner, app.origin, ['preview', 'link', 'portal']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['ssrf'] });
        expect(summary.halted).toBeNull();
        expect(summary.requests).toBe(app.log.length);
        expect(
          summary.results
            .map((entry) => `${entry.check_class} ${entry.verdict} ${entry.technique}`)
            .sort()
        ).toEqual([
          'ssrf inconclusive null',
          'ssrf resisted null',
          'ssrf vulnerable ssrf-response',
        ]);
        const findings = await owner<
          { title: string; review_status: string; reproduction: string }[]
        >`
          select title, review_status, reproduction from redteam_findings
          where workflow_id = ${workflowId}`;
        expect(findings.map((finding) => finding.title)).toEqual([
          'Server-side request forgery in GET /tools/preview (query parameter url)',
        ]);
        expect(findings[0]!.review_status).toBe('pending');
        // Every address that was sent names the target itself, and so does everything the
        // target fetched for it: its start page, a path that cannot exist, the start page.
        const sent = app.log
          .filter((entry) => entry.path !== '/')
          .map(
            (entry) =>
              new URLSearchParams(entry.query).get('url') ??
              new URLSearchParams(entry.query).get('next') ??
              ''
          );
        for (const value of sent.filter((entry) => entry !== 'https://docs.example.com/'))
          expect(new URL(value).origin).toBe(app.origin);
        expect(app.fetched).toHaveLength(3);
        expect(app.fetched[0]).toBe('/');
        expect(app.fetched[1]).toMatch(/^\/\.panoptes-control-[a-z0-9]{16}$/);
        expect(app.fetched[2]).toMatch(/^\/\?[a-z0-9]{8}$/);
        // The run read the start page once when it began and twice to recognize a copy of it,
        // for all three surfaces together.
        expect(app.log.filter((entry) => entry.path === '/' && entry.query === '')).toHaveLength(3);
        const checks = await ssrfChecks(owner, workflowId);
        expect(checks.get('/tools/preview')).toMatchObject({ review_status: 'pending' });
        expect(checks.get('/tools/link')).toMatchObject({ status: 'pass' });
        // A pass says what this class cannot see: a request whose answer is never shown.
        expect(checks.get('/tools/link')!.note).toContain(
          'A request that the application makes without showing the answer was not tested.'
        );
        // A page that shows the start page anyway cannot be judged, and is not passed.
        expect(checks.get('/portal')!.status).not.toBe('pass');
        expect(checks.get('/portal')!.note).toMatch(/no text that the tested page does not show/);
        // The fetched text is not kept.
        const stored = JSON.stringify([
          findings,
          await owner`select * from redteam_evidence where workflow_id = ${workflowId}`,
        ]);
        expect(stored).not.toContain('quarter close checklist');
      } finally {
        await app.close();
      }
    }));

  it('sends no payload when the start page cannot serve as the reference', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable', { startPage: 'redirect' });
      try {
        const workflowId = await seed(owner, app.origin, ['preview']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['ssrf'] });
        expect(summary.results).toMatchObject([{ check_class: 'ssrf', verdict: 'inconclusive' }]);
        // The application might follow the redirect to the other host, so it is never asked
        // to fetch its start page: the only requests to the preview are the benign ones.
        const previews = app.log
          .filter((entry) => entry.path === '/tools/preview')
          .map((entry) => new URLSearchParams(entry.query).get('url'));
        expect(previews.length).toBeGreaterThan(0);
        expect(previews.every((value) => value === 'https://docs.example.com/')).toBe(true);
        expect(app.fetched).toEqual([]);
        const check = (await ssrfChecks(owner, workflowId)).get('/tools/preview')!;
        expect(check.status).not.toBe('pass');
        expect(check.note).toMatch(/start page of the target could not be read whole \(HTTP 302\)/);
      } finally {
        await app.close();
      }
    }));

  it('reads the start page without the principal, as the application would fetch it', () =>
    withScannerTestDb(async (scanner, owner) => {
      const directory = await mkdtemp(join(tmpdir(), 'redteam-ssrf-key-'));
      const key = Buffer.alloc(32, 9);
      const file = join(directory, 'host-key');
      await writeFile(file, key, { mode: 0o400 });
      const env = { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: file };
      try {
        const origin = 'https://app.example.test';
        const workflowId = await seed(owner, origin, ['preview']);
        const sealed = sealOpaqueSecret(
          `redteam-principal:${workflowId}:alice`,
          'Bearer synthetic-active-principal',
          key
        );
        const [principal] = await owner<{ id: string }[]>`
          insert into redteam_principals
            (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
             authorization_auth_tag, authorization_masked, authorization_fingerprint)
          values
            (${workflowId}, 'alice', 'user', 'northwind', ${sealed.iv}, ${sealed.ciphertext},
             ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint}) returning id`;
        // The start page of a signed-in visitor shares no line with the public one.
        const signedIn = [
          '<html><head><title>Ledger workspace</title></head><body>',
          '<h1>Welcome back to your workspace, Avery</h1>',
          '<p>Three invoices of your tenant wait for approval today.</p>',
          '</body></html>',
        ].join('\n');
        const frame = (inner: string): string =>
          `<html><body><h1>Link preview</h1><pre>\n${inner}\n</pre></body></html>`;
        const calls: { path: string; query: string; credentialed: boolean }[] = [];
        const request: ActiveRequest = (options) => {
          const credentialed = options.authorization !== undefined;
          calls.push({ path: options.url.pathname, query: options.url.search, credentialed });
          const reply = (status: number, body: string) =>
            Promise.resolve({
              status,
              headers: { 'content-type': 'text/html; charset=utf-8' },
              body,
              truncated: false,
              body_bytes: Buffer.byteLength(body),
              body_sha256: createHash('sha256').update(body).digest('hex'),
            });
          if (options.url.pathname === '/') return reply(200, credentialed ? signedIn : START_PAGE);
          if (options.url.pathname !== '/tools/preview') return reply(404, NOT_FOUND_PAGE);
          if (!credentialed) return reply(401, 'Sign in to preview a link.');
          const value = options.url.searchParams.get('url') ?? '';
          const target = URL.canParse(value) ? new URL(value) : null;
          if (target === null) return reply(400, frame('Not an address.'));
          if (target.origin !== origin) return reply(200, frame('Northwind Ledger documentation.'));
          // The application fetches the address itself, without the caller's credentials.
          return reply(200, frame(target.pathname === '/' ? START_PAGE : NOT_FOUND_PAGE));
        };
        const summary = await runActive(
          scanner,
          workflowId,
          { check_classes: ['ssrf'], principal_id: principal!.id },
          {
            env,
            request,
            resolve: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
          }
        );
        expect(summary.results).toMatchObject([
          { check_class: 'ssrf', verdict: 'vulnerable', technique: 'ssrf-response' },
        ]);
        // Both readings of the reference went out without the principal.
        const anonymous = calls.filter((call) => call.path === '/' && !call.credentialed);
        expect(anonymous).toHaveLength(2);
        // The tested endpoint got the principal with every request.
        const previews = calls.filter((call) => call.path === '/tools/preview');
        expect(previews.length).toBeGreaterThan(0);
        expect(previews.every((call) => call.credentialed)).toBe(true);
      } finally {
        key.fill(0);
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('reports nothing once the preview takes only a listed host', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const workflowId = await seed(owner, app.origin, ['preview']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['ssrf'] });
        expect(summary.results).toMatchObject([{ check_class: 'ssrf', verdict: 'resisted' }]);
        expect(app.fetched).toEqual([]);
        expect((await ssrfChecks(owner, workflowId)).get('/tools/preview')).toMatchObject({
          status: 'pass',
        });
      } finally {
        await app.close();
      }
    }));
});
