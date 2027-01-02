import { randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { planRedteamWorkflow } from '@panoptes/capabilities';
import type { Job } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import type { JobContext } from '../loop.js';
import { redteamActive } from './active.js';

/** Delays a test asks for, in seconds. A real run asks for three and five. */
const DELAYS = [0.4, 0.7] as const;
/** How long the filter in front of /tarpit holds a request that names a sleep function. */
const HOLD_MS = 450;
/** How long /slow takes for every request. More than half of the first delay. */
const SLOW_MS = 260;

interface App {
  readonly origin: string;
  readonly log: { path: string; query: string }[];
  close(): Promise<void>;
}

const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * A synthetic Northwind Ledger target whose weaknesses show nothing in an answer. The database
 * is a real SQL engine with a sleep function that records the wait; the handler waits that
 * long before it answers, so a sleep that the engine runs once is one wait.
 */
async function startApp(mode: 'vulnerable' | 'fixed'): Promise<App> {
  const weak = mode === 'vulnerable';
  const database = new DatabaseSync(':memory:');
  let owed = 0;
  database.function('sleep', { deterministic: false }, (seconds) => {
    owed += Number(seconds) * 1000;
    return 0;
  });
  database.exec(`
    create table audit (id integer primary key, actor text, action text);
    insert into audit (actor, action) values ('avery', 'login'), ('avery', 'export'), ('sam', 'login');
  `);
  const log: App['log'] = [];
  const reply = (response: ServerResponse, status: number, body: unknown): void => {
    response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify(body));
  };
  /** A shell that knows one command. Separators and substitutions are read as a shell does. */
  const shell = (commandLine: string): number => {
    let total = 0;
    const commands = commandLine
      .replace(/\$\(([^()]*)\)|`([^`]*)`/g, (_match, inner: string, ticked: string) => {
        total += shell(inner ?? ticked ?? '');
        return '';
      })
      .split(/;|\||\n/);
    for (const command of commands) {
      const match = /^\s*sleep\s+([0-9.]+)\s*'?\s*$/.exec(command);
      if (match) total += Number(match[1]) * 1000;
    }
    return total;
  };
  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const url = new URL(request.url ?? '/', 'http://range.invalid');
    log.push({ path: url.pathname, query: decodeURIComponent(url.search) });
    const param = (name: string): string => url.searchParams.get(name) ?? '';
    if (url.pathname === '/api/audit') {
      // The answer never depends on the rows: only the time can show what the database did.
      owed = 0;
      try {
        if (weak)
          database.prepare(`select count(*) from audit where actor = '${param('actor')}'`).all();
        else database.prepare('select count(*) from audit where actor = ?').all(param('actor'));
      } catch {
        // Swallowed on purpose: the page shows no error.
      }
      const delay = owed;
      if (delay > 0) await wait(delay);
      reply(response, 200, { recorded: true });
      return;
    }
    if (url.pathname === '/tools/reach') {
      const host = param('host');
      if (!weak && !/^[a-z0-9.-]{1,253}$/.test(host)) {
        reply(response, 400, { error: 'invalid host' });
        return;
      }
      const delay = weak ? shell(`ping -c 1 ${host}`) : 0;
      if (delay > 0) await wait(delay);
      reply(response, 200, { queued: true });
      return;
    }
    if (url.pathname === '/tarpit') {
      // A filter that holds anything that names a sleep function, and then answers as usual.
      if (/sleep\(/i.test(url.search)) await wait(HOLD_MS);
      reply(response, 200, { results: [] });
      return;
    }
    if (url.pathname === '/slow') {
      await wait(SLOW_MS);
      reply(response, 200, { results: [] });
      return;
    }
    reply(response, 404, { error: 'not found' });
  };
  const server = createServer((request, response) => {
    handle(request, response).catch(() => response.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    log,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

const SURFACES = {
  audit: { location: '/api/audit', param: 'actor', example: 'avery' },
  reach: { location: '/tools/reach', param: 'host', example: 'example.com' },
  tarpit: { location: '/tarpit', param: 'term', example: 'ledger' },
  slow: { location: '/slow', param: 'term', example: 'ledger' },
} as const;

const requesters = new Map<string, string>();

async function seed(
  owner: Sql,
  origin: string,
  names: readonly (keyof typeof SURFACES)[]
): Promise<string> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic timing checks', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Timing workflow', 'internal', 'local', ${origin}, 100, true,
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
  input: Record<string, unknown> = {}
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
  return (await redteamActive({ timingDelays: DELAYS })(job, context)) as Summary;
}

/** The SQL injection check of the workflow's one surface. */
async function sqliCheck(owner: Sql, workflowId: string) {
  const [check] = await owner<{ status: string; review_status: string; note: string }[]>`
    select status, review_status, coalesce(note, '') as note from redteam_checks
    where workflow_id = ${workflowId} and check_class = 'sqli'`;
  return check!;
}

/** The requests to a path that ask a database to sleep, or a shell when `shell` is set. */
const sleeps = (app: App, path: string, shell = false): string[] =>
  app.log
    .filter((entry) => entry.path === path)
    .map((entry) => entry.query)
    .filter((query) => (shell ? /sleep [0-9]/.test(query) : /SLEEP\(/.test(query)));

describe('active checks that prove an injection by a delay', () => {
  it('proves a silent SQL injection and a silent command injection, each with one candidate', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const workflowId = await seed(owner, app.origin, ['audit', 'reach']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli', 'cmdi'] });
        expect(summary.halted).toBeNull();
        expect(summary.requests).toBe(app.log.length);
        const proven = summary.results
          .filter((entry) => entry.verdict === 'vulnerable')
          .map((entry) => `${entry.check_class} ${entry.technique}`);
        expect(proven.sort()).toEqual(['cmdi cmdi-time', 'sqli sqli-time']);
        const findings = await owner<
          { title: string; review_status: string; confidence: string; reproduction: string }[]
        >`select title, review_status, confidence, reproduction
          from redteam_findings where workflow_id = ${workflowId} order by title`;
        expect(findings.map((finding) => finding.title)).toEqual([
          'Operating system command injection (time-based, blind) in GET /tools/reach (query parameter host)',
          'SQL injection (time-based, blind) in GET /api/audit (query parameter actor)',
        ]);
        expect(findings.every((finding) => finding.review_status === 'pending')).toBe(true);
        expect(findings.every((finding) => finding.confidence === 'likely')).toBe(true);
        // One proof for the parameter: the first form that the engine runs, then nothing more.
        const audit = sleeps(app, '/api/audit');
        expect(audit).toHaveLength(4);
        expect(audit[0]).toContain(`SLEEP(${DELAYS[0]})`);
        expect(audit[1]).toContain('SLEEP(0)');
        expect(audit[2]).toContain(`SLEEP(${DELAYS[1]})`);
        expect(audit[3]).toContain('SLEEP(0)');
        // The shell proof is the first form as well: a delay, no delay, a longer delay, no delay.
        expect(sleeps(app, '/tools/reach', true)).toEqual([
          `?host=example.com;sleep ${DELAYS[0]}`,
          '?host=example.com;sleep 0',
          `?host=example.com;sleep ${DELAYS[1]}`,
          '?host=example.com;sleep 0',
        ]);
        // The evidence holds the time of each answer, so a reviewer can see the proof.
        const proofs = await owner<
          {
            response_meta: {
              facts: Record<string, unknown>;
              responses: { probe: string; elapsed_ms: number }[];
            };
          }[]
        >`
          select response_meta from redteam_evidence
          where workflow_id = ${workflowId} and response_meta->>'verdict' = 'vulnerable'`;
        expect(proofs).toHaveLength(2);
        for (const { response_meta: proof } of proofs) {
          expect(proof.facts).toMatchObject({
            delay_ms: DELAYS[0] * 1000,
            second_delay_ms: DELAYS[1] * 1000,
            reproduced: true,
          });
          const times = new Map(proof.responses.map((entry) => [entry.probe, entry.elapsed_ms]));
          expect([...times.keys()]).toEqual(['delay', 'zero', 'delay-again', 'zero-again']);
          expect(times.get('delay')).toBeGreaterThanOrEqual(DELAYS[0] * 1000 * 0.95);
          expect(times.get('delay-again')).toBeGreaterThanOrEqual(DELAYS[1] * 1000 * 0.95);
          expect(times.get('zero')).toBeLessThan((DELAYS[0] * 1000) / 2);
          expect(times.get('zero-again')).toBeLessThan((DELAYS[0] * 1000) / 2);
        }
      } finally {
        await app.close();
      }
    }));

  it('sends no delay payload when the run switches timing off', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const workflowId = await seed(owner, app.origin, ['audit', 'reach']);
        const summary = await runActive(scanner, workflowId, {
          check_classes: ['sqli', 'cmdi'],
          include_timing: false,
        });
        expect(app.log.some((entry) => /sleep/i.test(entry.query))).toBe(false);
        // Nothing in an answer shows these two, so without timing nothing is proven.
        expect(summary.vulnerable).toBe(0);
        // A check that passed this way says what it left out, so that the pass is not read as
        // a test of an injection that shows nothing in the answer.
        const notes = await owner<{ check_class: string; status: string; note: string }[]>`
          select check_class, status, coalesce(note, '') as note from redteam_checks
          where workflow_id = ${workflowId} and check_class in ('sqli', 'cmdi')
          order by check_class`;
        expect(notes).toHaveLength(4);
        for (const check of notes) {
          expect(check.status).toBe('pass');
          expect(check.note).toContain(
            'Delay payloads were off, so an injection that shows nothing in the answer was not tested. Run again with recheck and delay payloads on to test it.'
          );
        }
      } finally {
        await app.close();
      }
    }));

  it('asks a fixed target to wait once per form and reports nothing', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('fixed');
      try {
        const workflowId = await seed(owner, app.origin, ['audit']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(summary.results).toMatchObject([{ check_class: 'sqli', verdict: 'resisted' }]);
        // One request per delay form and no confirmation.
        const sent = sleeps(app, '/api/audit');
        expect(sent).toHaveLength(2);
        expect(sent.every((query) => query.includes(`SLEEP(${DELAYS[0]})`))).toBe(true);
        const passed = await sqliCheck(owner, workflowId);
        expect(passed).toMatchObject({ status: 'pass', review_status: 'not_required' });
        // With delays on the pass covers them, and the note has nothing to add.
        expect(passed.note).not.toContain('Delay payloads were off');
      } finally {
        await app.close();
      }
    }));

  it('does not take a filter that holds the request for a delay in the database', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const workflowId = await seed(owner, app.origin, ['tarpit']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(summary.vulnerable).toBe(0);
        expect(summary.results).toMatchObject([{ check_class: 'sqli', verdict: 'inconclusive' }]);
        const check = await sqliCheck(owner, workflowId);
        expect(check.review_status).toBe('not_required');
        expect(check.status).not.toBe('pass');
        expect(check.note).toMatch(/The same payload without a delay is slow as well/);
        // The longer delay is asked for only after the control was quick.
        const sent = sleeps(app, '/tarpit');
        expect(sent.some((query) => query.includes(`SLEEP(${DELAYS[1]})`))).toBe(false);
        expect(sent.filter((query) => query.includes('SLEEP(0)'))).toHaveLength(2);
        expect(
          await owner`select 1 from redteam_findings where workflow_id = ${workflowId}`
        ).toHaveLength(0);
      } finally {
        await app.close();
      }
    }));

  it('sends no delay payload to a page that is slow by itself', () =>
    withScannerTestDb(async (scanner, owner) => {
      const app = await startApp('vulnerable');
      try {
        const workflowId = await seed(owner, app.origin, ['slow']);
        const summary = await runActive(scanner, workflowId, { check_classes: ['sqli'] });
        expect(sleeps(app, '/slow')).toEqual([]);
        expect(summary.results).toMatchObject([{ check_class: 'sqli', verdict: 'inconclusive' }]);
        const check = await sqliCheck(owner, workflowId);
        expect(check.status).not.toBe('pass');
        expect(check.note).toMatch(/too long for a delay of 400 ms to show/);
      } finally {
        await app.close();
      }
    }));
});
