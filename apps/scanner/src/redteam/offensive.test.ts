import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, expect, it } from 'vitest';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import type { Job } from '@panoptes/core';
import { sealOpaqueSecret } from '@panoptes/models';
import type { FetchedBranch } from '../inventory/git.js';
import type { JobContext, JobHandler } from '../loop.js';
import {
  buildCommandFor,
  redteamOffensive,
  renderOffensiveBody,
  runBuildCommand,
  type BuildResult,
} from './offensive.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const PUBLIC_ADDRESS = [{ address: '93.184.216.34', family: 4 as const }];

type OffensiveTestResult = {
  results: Array<{ ok: boolean }>;
  ok?: boolean;
  commit?: string;
};

async function resultOf(handler: JobHandler, ...args: Parameters<JobHandler>) {
  return (await handler(...args)) as OffensiveTestResult;
}

/** The administrator who queued the actions of each seeded workflow. */
const requesters = new Map<string, string>();

async function seed(owner: Sql) {
  await owner`insert into repos (name, url, branches, enabled)
    values ('demo/api-service', 'https://github.com/example/demo.git', array['main'], true)`;
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic offensive', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, source_repo, source_branch, auto_advance)
    values
      (${engagement!.id}, 'Offensive workflow', 'internal', 'local', 'https://example.test', 100,
       true, 'offensive', 'https://github.com/example/demo.git', 'main', false) returning id`;
  await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflow!.id}, 'example.test')`;
  const [surface] = await owner<{ id: string }[]>`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, source)
    values
      (${workflow!.id}, ${`surface-${randomUUID()}`}, 'route', '/login', 'POST', 'user', 'test')
    returning id`;
  const [account] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
  requesters.set(workflow!.id, account!.id);
  return { workflowId: workflow!.id, surfaceId: surface!.id, accountId: account!.id };
}

function job(workflowId: string, input: Record<string, unknown>): Job {
  return {
    payload: {
      text: JSON.stringify({
        workflow_id: workflowId,
        acknowledged: true,
        requested_by: { account_id: requesters.get(workflowId) },
        ...input,
      }),
    },
  } as unknown as Job;
}

function context(db: Sql): JobContext {
  return { db, signal: new AbortController().signal, heartbeat: () => Promise.resolve() };
}

async function waitForFile(path: string): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      await readFile(path, 'utf8');
      return;
    } catch {
      await delay(10);
    }
  }
  throw new Error(`Timed out waiting for ${path}`);
}

async function processGone(pid: number): Promise<boolean> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    await delay(10);
  }
  return false;
}

function killIfPresent(pid: number): void {
  try {
    process.kill(pid, 'SIGKILL');
  } catch {
    return;
  }
}

function response(body = 'synthetic-response'): {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
} {
  return { status: 200, headers: {}, body: new TextEncoder().encode(body) };
}

async function syntheticKey() {
  const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-key-'));
  const key = Buffer.alloc(32, 7);
  const file = join(directory, 'host-key');
  await writeFile(file, key, { mode: 0o400 });
  return {
    directory,
    key,
    env: { ...process.env, PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: file },
  };
}

async function addPrincipal(
  owner: Sql,
  workflowId: string,
  name: string,
  plaintext: string,
  key: Uint8Array
): Promise<string> {
  const sealed = sealOpaqueSecret(`redteam-principal:${workflowId}:${name}`, plaintext, key);
  const [row] = await owner<{ id: string }[]>`
    insert into redteam_principals
      (workflow_id, name, role, tenant, authorization_iv, authorization_ciphertext,
       authorization_auth_tag, authorization_masked, authorization_fingerprint)
    values
      (${workflowId}, ${name}, 'user', ${`tenant-${name}`}, ${sealed.iv}, ${sealed.ciphertext},
       ${sealed.authTag}, 'Configured', ${sealed.secretFingerprint}) returning id`;
  return row!.id;
}

describe('offensive red-team actions', () => {
  it('dispatches the real anonymous HTTP action and persists only bounded metadata', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const received: { method?: string; path?: string; body?: string } = {};
      const server = createServer((request, response) => {
        received.method = request.method ?? '';
        received.path = request.url ?? '';
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => {
          received.body = Buffer.concat(chunks).toString('utf8');
          response.writeHead(201, { location: '/callback?code=synthetic-private-code' });
          response.end('synthetic-private-response');
        });
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      try {
        const address = server.address();
        if (address === null || typeof address === 'string')
          throw new Error('Missing fixture port');
        const url = `http://127.0.0.1:${address.port}/action`;
        await owner`update redteam_workflows set base_url = ${url} where id = ${workflowId}`;
        await owner`update redteam_surfaces set location = ${url} where id = ${surfaceId}`;
        await owner`delete from redteam_scope_rules where workflow_id = ${workflowId}`;
        await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflowId}, ${url})`;
        const result = await resultOf(
          redteamOffensive(),
          job(workflowId, {
            action: 'exploit_chain',
            surface_id: surfaceId,
            steps: [
              {
                method: 'POST',
                path: '/action',
                body_template: '{"synthetic":"benign-request-body"}',
                content_type: 'application/json',
              },
            ],
          }),
          context(scanner)
        );
        expect(result.results[0]).toMatchObject({ ok: true, status: 201 });
        expect(received).toEqual({
          method: 'POST',
          path: '/action',
          body: '{"synthetic":"benign-request-body"}',
        });
        const rows =
          await scanner`select request_meta, response_meta from redteam_evidence where workflow_id = ${workflowId}`;
        expect(rows).toHaveLength(1);
        expect(rows[0]?.response_meta).toMatchObject({
          status: 201,
          headers: { location: '/callback' },
        });
        const stored = JSON.stringify(rows);
        expect(stored).not.toContain('benign-request-body');
        expect(stored).not.toContain('synthetic-private-response');
        expect(stored).not.toContain('synthetic-private-code');
      } finally {
        server.closeAllConnections();
        await new Promise<void>((resolve, reject) =>
          server.close((error) => (error === undefined ? resolve() : reject(error)))
        );
      }
    }));

  it('renders only known placeholders and allowlists build commands', () => {
    expect(
      renderOffensiveBody(
        '{"user":"{{principal}}","password":"{{authorization}}"}',
        { name: 'alice', role: 'user', tenant: 'tenant-a' },
        'secret'
      )
    ).toBe('{"user":"alice","password":"secret"}');
    expect(() =>
      renderOffensiveBody(
        '{{unknown}}',
        { name: 'alice', role: 'user', tenant: 'tenant-a' },
        'secret'
      )
    ).toThrow('unknown placeholder');
    expect(buildCommandFor('pnpm build')).toEqual({ command: 'pnpm', args: ['build'] });
    expect(() => buildCommandFor('rm -rf /')).toThrow('not allowlisted');
  });

  it('runs an exploit chain without storing request bodies or response bodies', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const methods: string[] = [];
      const handler = redteamOffensive({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve(PUBLIC_ADDRESS),
        request: (options) => {
          methods.push(options.method);
          return Promise.resolve(response('response-secret'));
        },
      });
      const result = await resultOf(
        handler,
        job(workflowId, {
          action: 'exploit_chain',
          surface_id: surfaceId,
          steps: [
            { method: 'POST', path: '/api/one', body_template: '{"synthetic":true}' },
            { method: 'PATCH', path: '/api/two' },
          ],
        }),
        context(scanner)
      );
      expect(methods).toEqual(['POST', 'PATCH']);
      expect(result).toMatchObject({ action: 'exploit_chain' });
      expect(result.results).toHaveLength(2);
      const evidence =
        await scanner`select summary, request_meta, response_meta from redteam_evidence where workflow_id = ${workflowId}`;
      expect(evidence).toHaveLength(2);
      expect(JSON.stringify(evidence)).not.toContain('response-secret');
      expect(JSON.stringify(evidence)).not.toContain('synthetic');
    }));

  it('bounds brute force and uses sealed candidate values without logging them', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const synthetic = await syntheticKey();
      try {
        const principalId = await addPrincipal(owner, workflowId, 'alice', 'secret', synthetic.key);
        const authorizations: (string | undefined)[] = [];
        const handler = redteamOffensive({
          env: synthetic.env,
          now: () => NOW,
          sleep: async () => {},
          resolve: () => Promise.resolve(PUBLIC_ADDRESS),
          request: (options) => {
            authorizations.push(options.authorization);
            return Promise.resolve(response());
          },
        });
        const result = await resultOf(
          handler,
          job(workflowId, {
            action: 'brute_force',
            surface_id: surfaceId,
            principal_ids: [principalId],
            attempts: 3,
            body_template: '{"password":"{{authorization}}"}',
            content_type: 'application/json',
          }),
          context(scanner)
        );
        expect(authorizations).toEqual(['secret', 'secret:1', 'secret:2']);
        expect(result.results).toHaveLength(3);
        const evidence =
          await scanner`select request_meta, response_meta from redteam_evidence where workflow_id = ${workflowId}`;
        expect(JSON.stringify(evidence)).not.toContain('secret');
      } finally {
        await rm(synthetic.directory, { recursive: true, force: true });
      }
    }));

  it('stuffs each selected principal once with its own sealed value', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const synthetic = await syntheticKey();
      try {
        const first = await addPrincipal(owner, workflowId, 'alice', 'first-secret', synthetic.key);
        const second = await addPrincipal(owner, workflowId, 'bob', 'second-secret', synthetic.key);
        const authorizations: (string | undefined)[] = [];
        const handler = redteamOffensive({
          env: synthetic.env,
          now: () => NOW,
          sleep: async () => {},
          resolve: () => Promise.resolve(PUBLIC_ADDRESS),
          request: (options) => {
            authorizations.push(options.authorization);
            return Promise.resolve(response());
          },
        });
        await handler(
          job(workflowId, {
            action: 'credential_stuffing',
            surface_id: surfaceId,
            principal_ids: [first, second],
            body_template: 'user={{principal}}&password={{authorization}}',
            content_type: 'application/x-www-form-urlencoded',
          }),
          context(scanner)
        );
        expect(authorizations).toEqual(['first-secret', 'second-secret']);
      } finally {
        await rm(synthetic.directory, { recursive: true, force: true });
      }
    }));

  it.each(['http', 'rotated', 'cancelled'] as const)(
    'blocks offensive credentials before dispatch when %s',
    (scenario) =>
      withScannerTestDb(async (scanner, owner) => {
        const { workflowId, surfaceId } = await seed(owner);
        const synthetic = await syntheticKey();
        const controller = new AbortController();
        try {
          const principalId = await addPrincipal(
            owner,
            workflowId,
            'alice',
            'synthetic-secret',
            synthetic.key
          );
          if (scenario === 'http')
            await owner`update redteam_workflows set base_url = 'http://example.test' where id = ${workflowId}`;
          let requests = 0;
          const handler = redteamOffensive({
            env: synthetic.env,
            now: () => NOW,
            sleep: async () => {},
            resolve: async () => {
              if (scenario === 'rotated')
                await owner`update redteam_principals set authorization_fingerprint = ${'b'.repeat(64)} where id = ${principalId}`;
              if (scenario === 'cancelled') controller.abort();
              return PUBLIC_ADDRESS;
            },
            request: () => {
              requests += 1;
              return Promise.resolve(response());
            },
          });
          const result = await resultOf(
            handler,
            job(workflowId, {
              action: 'exploit_chain',
              surface_id: surfaceId,
              principal_ids: [principalId],
              steps: [{ method: 'POST', path: '/api/one' }],
            }),
            { ...context(scanner), signal: controller.signal }
          );
          expect(requests).toBe(0);
          expect(result.results[0]).toMatchObject({ ok: false });
        } finally {
          await rm(synthetic.directory, { recursive: true, force: true });
        }
      })
  );

  it('sends a principal only to the origin of the workflow base URL', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const synthetic = await syntheticKey();
      try {
        const principalId = await addPrincipal(
          owner,
          workflowId,
          'alice',
          'first-secret',
          synthetic.key
        );
        // A second origin is in scope and has a reviewed surface. The rule does not ask who runs
        // it: the principal belongs to the application at the base URL.
        await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflowId}, 'api.example.test')`;
        const [other] = await owner<{ id: string }[]>`
          insert into redteam_surfaces
            (workflow_id, dedupe_key, kind, location, method, reach, source)
          values (${workflowId}, ${`surface-${randomUUID()}`}, 'route',
            'https://api.example.test/login', 'POST', 'user', 'test')
          returning id`;
        const sent: { url: string; credentialed: boolean }[] = [];
        const handler = redteamOffensive({
          env: synthetic.env,
          now: () => NOW,
          sleep: async () => {},
          resolve: () => Promise.resolve(PUBLIC_ADDRESS),
          request: (options) => {
            sent.push({
              url: options.url.toString(),
              credentialed: options.authorization !== undefined,
            });
            return Promise.resolve(response());
          },
        });
        const chain = (surface: string, principals: string[]) =>
          resultOf(
            handler,
            job(workflowId, {
              action: 'exploit_chain',
              surface_id: surface,
              ...(principals.length === 0 ? {} : { principal_ids: principals }),
              steps: [{ method: 'POST', path: '/api/one' }],
            }),
            context(scanner)
          );
        const refused = await chain(other!.id, [principalId]);
        expect(sent).toEqual([]);
        expect(refused.results[0]).toMatchObject({
          ok: false,
          error: 'principal authorization is sent only to the origin of the workflow base URL',
        });
        // Without a principal the other origin is tested, and the base origin gets the principal.
        await chain(other!.id, []);
        await chain(surfaceId, [principalId]);
        expect(sent).toEqual([
          { url: 'https://api.example.test/api/one', credentialed: false },
          { url: 'https://example.test/api/one', credentialed: true },
        ]);
        // A stuffing action carries its credential in the body, and is held to the same rule.
        const stuffed = await resultOf(
          handler,
          job(workflowId, {
            action: 'credential_stuffing',
            surface_id: other!.id,
            principal_ids: [principalId],
            body_template: 'user={{principal}}&password={{authorization}}',
            content_type: 'application/x-www-form-urlencoded',
          }),
          context(scanner)
        );
        expect(sent).toHaveLength(2);
        expect(stuffed.results[0]).toMatchObject({ ok: false });
        // A workflow without a base URL has no origin that a principal belongs to.
        await owner`update redteam_workflows set base_url = null where id = ${workflowId}`;
        const unbound = await chain(other!.id, [principalId]);
        expect(sent).toHaveLength(2);
        expect(unbound.results[0]).toMatchObject({ ok: false });
      } finally {
        await rm(synthetic.directory, { recursive: true, force: true });
      }
    }));

  it.each(['demoted', 'disabled', 'during admission'] as const)(
    'runs no action for a requester who is no longer an active administrator (%s)',
    (change) =>
      withScannerTestDb(async (scanner, owner) => {
        const { workflowId, surfaceId, accountId } = await seed(owner);
        const lose = async (): Promise<void> => {
          if (change === 'disabled')
            await owner`update accounts set disabled_at = now() where id = ${accountId}`;
          else await owner`update accounts set role = 'member' where id = ${accountId}`;
        };
        if (change !== 'during admission') await lose();
        let requests = 0;
        const handler = redteamOffensive({
          now: () => NOW,
          sleep: async () => {},
          resolve: async () => {
            if (change === 'during admission') await lose();
            return PUBLIC_ADDRESS;
          },
          request: () => {
            requests += 1;
            return Promise.resolve(response());
          },
        });
        const result = await resultOf(
          handler,
          job(workflowId, {
            action: 'exploit_chain',
            surface_id: surfaceId,
            steps: [{ method: 'POST', path: '/api/one' }],
          }),
          context(scanner)
        );
        expect(requests, change).toBe(0);
        if (change === 'during admission')
          expect(result.results[0], change).toMatchObject({
            ok: false,
            error: 'the administrator who queued this action is no longer active',
          });
        else expect(result, change).toMatchObject({ skipped: 1, reason: 'requester_inactive' });
      })
  );

  it('refuses a job that names no requester', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      let requests = 0;
      const handler = redteamOffensive({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve(PUBLIC_ADDRESS),
        request: () => {
          requests += 1;
          return Promise.resolve(response());
        },
      });
      const unsigned = {
        payload: {
          text: JSON.stringify({
            workflow_id: workflowId,
            acknowledged: true,
            action: 'exploit_chain',
            surface_id: surfaceId,
            steps: [{ method: 'POST', path: '/api/one' }],
          }),
        },
      } as unknown as Job;
      await expect(handler(unsigned, context(scanner))).rejects.toThrow();
      expect(requests).toBe(0);
    }));

  it('does not build for a requester who loses the administrator role during the fetch', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, accountId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-requester-'));
      let cleaned = false;
      let built = false;
      const fetched = {
        commit: 'a'.repeat(40),
        checkout: async (destination: string) => {
          await mkdir(destination, { recursive: true });
        },
        cleanup: () => {
          cleaned = true;
          return Promise.resolve();
        },
      } as unknown as FetchedBranch;
      const handler = redteamOffensive({
        scratchDir: directory,
        fetchBranch: async () => {
          await owner`update accounts set role = 'member' where id = ${accountId}`;
          return fetched;
        },
        runBuild: () => {
          built = true;
          return Promise.resolve({
            exitCode: 0,
            stdoutBytes: 0,
            stderrBytes: 0,
            timedOut: false,
            tooLarge: false,
          });
        },
      });
      try {
        await expect(
          resultOf(
            handler,
            job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
            context(scanner)
          )
        ).rejects.toThrow('the administrator who queued this build is no longer active');
        expect(built).toBe(false);
        expect(cleaned).toBe(true);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('sends nothing when the current scope no longer admits the target', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      await owner`delete from redteam_scope_rules where workflow_id = ${workflowId}`;
      let requests = 0;
      const handler = redteamOffensive({
        now: () => NOW,
        sleep: async () => {},
        resolve: () => Promise.resolve(PUBLIC_ADDRESS),
        request: () => {
          requests += 1;
          return Promise.resolve(response());
        },
      });
      const result = await resultOf(
        handler,
        job(workflowId, {
          action: 'exploit_chain',
          surface_id: surfaceId,
          steps: [{ method: 'POST', path: '/api/one' }],
        }),
        context(scanner)
      );
      expect(requests).toBe(0);
      expect(result.results[0]).toMatchObject({ ok: false });
    }));

  it('sends nothing when the reviewed surface changes during admission', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      let requests = 0;
      const handler = redteamOffensive({
        now: () => NOW,
        sleep: async () => {},
        resolve: async () => {
          await scanner`update redteam_surfaces set location = '/changed' where id = ${surfaceId}`;
          return PUBLIC_ADDRESS;
        },
        request: () => {
          requests += 1;
          return Promise.resolve(response());
        },
      });
      const result = await resultOf(
        handler,
        job(workflowId, {
          action: 'exploit_chain',
          surface_id: surfaceId,
          steps: [{ method: 'POST', path: '/api/one' }],
        }),
        context(scanner)
      );
      expect(requests).toBe(0);
      expect(result.results[0]).toMatchObject({ ok: false });
    }));

  it('revalidates policy changes before reserving a request slot', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      await owner`insert into redteam_request_slots (workflow_id, host, slot)
        values (${workflowId}, 'example.test', ${NOW})`;
      let resolutions = 0;
      let requests = 0;
      const handler = redteamOffensive({
        now: () => NOW,
        sleep: async () => {},
        resolve: async () => {
          resolutions += 1;
          if (resolutions === 1)
            await owner`update redteam_workflows set rate_limit = 1 where id = ${workflowId}`;
          return PUBLIC_ADDRESS;
        },
        request: () => {
          requests += 1;
          return Promise.resolve(response());
        },
      });
      const result = await resultOf(
        handler,
        job(workflowId, {
          action: 'exploit_chain',
          surface_id: surfaceId,
          steps: [{ method: 'POST', path: '/api/one' }],
        }),
        context(scanner)
      );
      expect(requests).toBe(0);
      expect(resolutions).toBe(2);
      expect(result.results[0]).toMatchObject({
        ok: false,
        error: 'the shared per-host request rate limit was exhausted',
      });
    }));

  it('runs an allowlisted repository build in a disposable checkout and cleans up', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-build-'));
      let cleaned = false;
      let built = false;
      const fetched = {
        commit: 'a'.repeat(40),
        checkout: async (destination: string) => {
          await mkdir(destination, { recursive: true });
        },
        cleanup: () => {
          cleaned = true;
          return Promise.resolve();
        },
      } as unknown as FetchedBranch;
      const handler = redteamOffensive({
        scratchDir: directory,
        fetchBranch: () => Promise.resolve(fetched),
        runBuild: (options): Promise<BuildResult> => {
          built = true;
          expect(options.command).toBe('pnpm');
          expect(options.args).toEqual(['build']);
          expect(options.cwd).toContain('repo');
          return Promise.resolve({
            exitCode: 0,
            stdoutBytes: 0,
            stderrBytes: 0,
            timedOut: false,
            tooLarge: false,
          });
        },
      });
      try {
        const result = await resultOf(
          handler,
          job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
          context(scanner)
        );
        expect(result).toMatchObject({ ok: true, commit: 'a'.repeat(40) });
        expect(built).toBe(true);
        expect(cleaned).toBe(true);
        const evidence =
          await scanner`select response_meta from redteam_evidence where workflow_id = ${workflowId}`;
        expect(evidence[0]?.response_meta).toMatchObject({ exit_code: 0 });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('blocks the default build before fetching when resource delegation is absent', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      let fetched = false;
      const handler = redteamOffensive({
        env: {},
        scratchDir: tmpdir(),
        fetchBranch: () => {
          fetched = true;
          return Promise.reject(new Error('must not fetch'));
        },
      });
      await expect(
        handler(
          job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
          context(scanner)
        )
      ).rejects.toThrow('delegated cgroup-v2 subtree');
      expect(fetched).toBe(false);
    }));

  it('revalidates watched repository enablement after token retrieval', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      await owner`update redteam_workflows set source_repo = 'demo/api-service' where id = ${workflowId}`;
      let fetched = false;
      const handler = redteamOffensive({
        scratchDir: tmpdir(),
        token: async () => {
          await owner`update repos set enabled = false`;
          return undefined;
        },
        fetchBranch: () => {
          fetched = true;
          return Promise.reject(new Error('must not fetch'));
        },
        runBuild: () => Promise.reject(new Error('must not build')),
      });
      await expect(
        handler(
          job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
          context(scanner)
        )
      ).rejects.toThrow('watched repository authorization changed');
      expect(fetched).toBe(false);
    }));

  it('does not build after write acknowledgement is revoked during fetch', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-revoked-'));
      let cleaned = false;
      let built = false;
      const fetched = {
        commit: 'a'.repeat(40),
        checkout: async (destination: string) => {
          await mkdir(destination, { recursive: true });
        },
        cleanup: () => {
          cleaned = true;
          return Promise.resolve();
        },
      } as unknown as FetchedBranch;
      const handler = redteamOffensive({
        scratchDir: directory,
        fetchBranch: async () => {
          await owner`update redteam_workflows set write_acknowledged = false where id = ${workflowId}`;
          return fetched;
        },
        runBuild: () => {
          built = true;
          return Promise.resolve({
            exitCode: 0,
            stdoutBytes: 0,
            stderrBytes: 0,
            timedOut: false,
            tooLarge: false,
          });
        },
      });
      try {
        await expect(
          resultOf(
            handler,
            job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
            context(scanner)
          )
        ).rejects.toThrow('the workflow authorization or source changed before the build');
        expect(built).toBe(false);
        expect(cleaned).toBe(true);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not fetch after token retrieval revokes authorization', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-token-'));
      let fetchCalled = false;
      const handler = redteamOffensive({
        scratchDir: directory,
        token: async () => {
          await owner`update redteam_workflows set write_acknowledged = false where id = ${workflowId}`;
          return undefined;
        },
        fetchBranch: () => {
          fetchCalled = true;
          return Promise.reject(new Error('fetch should not run'));
        },
        runBuild: () => Promise.reject(new Error('build should not run')),
      });
      try {
        await expect(
          resultOf(
            handler,
            job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
            context(scanner)
          )
        ).rejects.toThrow('the workflow authorization or source changed before the build');
        expect(fetchCalled).toBe(false);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('does not build when checkout revokes authorization', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-checkout-'));
      let cleaned = false;
      let built = false;
      const fetched = {
        commit: 'a'.repeat(40),
        checkout: async (destination: string) => {
          await mkdir(destination, { recursive: true });
          await owner`update redteam_workflows set write_acknowledged = false where id = ${workflowId}`;
        },
        cleanup: () => {
          cleaned = true;
          return Promise.resolve();
        },
      } as unknown as FetchedBranch;
      const handler = redteamOffensive({
        scratchDir: directory,
        fetchBranch: () => Promise.resolve(fetched),
        runBuild: () => {
          built = true;
          return Promise.resolve({
            exitCode: 0,
            stdoutBytes: 0,
            stderrBytes: 0,
            timedOut: false,
            tooLarge: false,
          });
        },
      });
      try {
        await expect(
          resultOf(
            handler,
            job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
            context(scanner)
          )
        ).rejects.toThrow('the workflow authorization or source changed before the build');
        expect(built).toBe(false);
        expect(cleaned).toBe(true);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  it('runs fetched cleanup when checkout removal fails', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId } = await seed(owner);
      const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-cleanup-'));
      let cleaned = false;
      const fetched = {
        commit: 'a'.repeat(40),
        checkout: async (destination: string) => {
          await mkdir(destination, { recursive: true });
        },
        cleanup: () => {
          cleaned = true;
          return Promise.resolve();
        },
      } as unknown as FetchedBranch;
      const handler = redteamOffensive({
        scratchDir: directory,
        fetchBranch: () => Promise.resolve(fetched),
        runBuild: () =>
          Promise.resolve({
            exitCode: 0,
            stdoutBytes: 0,
            stderrBytes: 0,
            timedOut: false,
            tooLarge: false,
          }),
        remove: () => Promise.reject(new Error('synthetic removal failure')),
      });
      try {
        await expect(
          resultOf(
            handler,
            job(workflowId, { action: 'repository_build', command: 'pnpm build' }),
            context(scanner)
          )
        ).rejects.toThrow('synthetic removal failure');
        expect(cleaned).toBe(true);
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }));

  // Real process-group signaling cannot be driven by fake timers; this integration test needs the platform clock.
  it('opens the real subprocess gate only after resource attachment succeeds', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-gate-'));
    const marker = join(directory, 'started');
    let attached = false;
    try {
      const script = "require('node:fs').writeFileSync(process.argv[1],'started')";
      const result = await runBuildCommand({
        command: process.execPath,
        args: ['-e', script, marker],
        cwd: directory,
        signal: new AbortController().signal,
        timeoutMs: 2000,
        beforeStart: async (pid) => {
          expect(pid).toBeGreaterThan(0);
          await expect(readFile(marker)).rejects.toThrow();
          attached = true;
        },
      });
      expect(attached).toBe(true);
      expect(result.exitCode).toBe(0);
      expect(await readFile(marker, 'utf8')).toBe('started');
      await rm(marker);
      await expect(
        runBuildCommand({
          command: process.execPath,
          args: ['-e', script, marker],
          cwd: directory,
          signal: new AbortController().signal,
          timeoutMs: 2000,
          beforeStart: () => Promise.reject(new Error('synthetic resource attachment failure')),
        })
      ).rejects.toThrow('synthetic resource attachment failure');
      await expect(readFile(marker)).rejects.toThrow();
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('kills background helpers after a successful leader exit', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-background-'));
    const parentScript = join(directory, 'parent.cjs');
    const pidFile = join(directory, 'helper.pid');
    let helperPid: number | undefined;
    try {
      await writeFile(
        parentScript,
        `const { spawn } = require('node:child_process');
const { writeFileSync } = require('node:fs');
const helper = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
writeFileSync(process.argv[2], String(helper.pid));
helper.unref();
`,
        { mode: 0o600 }
      );
      const result = await runBuildCommand({
        command: process.execPath,
        args: [parentScript, pidFile],
        cwd: directory,
        signal: new AbortController().signal,
        timeoutMs: 5_000,
      });
      helperPid = Number(await readFile(pidFile, 'utf8'));
      expect(result.exitCode).toBe(0);
      expect(result.timedOut).toBe(false);
      expect(await processGone(helperPid)).toBe(true);
    } finally {
      if (helperPid !== undefined) killIfPresent(helperPid);
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('kills process-group helpers when an aborted leader exits', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-abort-'));
    const parentScript = join(directory, 'parent.cjs');
    const helperScript = join(directory, 'helper.cjs');
    const pidFile = join(directory, 'helper.pid');
    const readyFile = join(directory, 'helper.ready');
    const controller = new AbortController();
    let running: Promise<BuildResult> | undefined;
    let helperPid: number | undefined;
    try {
      await writeFile(
        parentScript,
        `const { spawn } = require('node:child_process');
const { writeFileSync } = require('node:fs');
const helper = spawn(process.execPath, [process.argv[3], process.argv[4]], { stdio: 'ignore' });
writeFileSync(process.argv[2], String(helper.pid));
process.on('SIGTERM', () => process.exit(0));
setInterval(() => {}, 1000);
`,
        { mode: 0o600 }
      );
      await writeFile(
        helperScript,
        `process.on('SIGTERM', () => {});
require('node:fs').writeFileSync(process.argv[2], 'ready');
setInterval(() => {}, 1000);
`,
        { mode: 0o600 }
      );
      running = runBuildCommand({
        command: process.execPath,
        args: [parentScript, pidFile, helperScript, readyFile],
        cwd: directory,
        signal: controller.signal,
        timeoutMs: 5_000,
      });
      await waitForFile(readyFile);
      const pid = Number(await readFile(pidFile, 'utf8'));
      helperPid = pid;
      controller.abort();
      const result = await running;
      expect(result.aborted).toBe(true);
      expect(await processGone(pid)).toBe(true);
    } finally {
      controller.abort();
      if (running !== undefined) await running.catch(() => undefined);
      if (helperPid !== undefined) killIfPresent(helperPid);
      await rm(directory, { recursive: true, force: true });
    }
  });

  it('runs a real build subprocess and kills a timed-out process group', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'redteam-offensive-process-'));
    const executable = join(directory, 'pnpm');
    const previousPath = process.env.PATH;
    try {
      await writeFile(executable, '#!/bin/sh\nprintf synthetic\nexit 0\n', { mode: 0o755 });
      await chmod(executable, 0o755);
      process.env.PATH = `${directory}:${previousPath ?? ''}`;
      const ok = await runBuildCommand({
        command: 'pnpm',
        args: ['build'],
        cwd: directory,
        signal: new AbortController().signal,
        timeoutMs: 1_000,
      });
      expect(ok.exitCode).toBe(0);
      expect(ok.stdoutBytes).toBeGreaterThan(0);
      await writeFile(executable, "#!/bin/sh\ntrap '' TERM\nsleep 5\n", { mode: 0o755 });
      const timedOut = await runBuildCommand({
        command: 'pnpm',
        args: ['build'],
        cwd: directory,
        signal: new AbortController().signal,
        timeoutMs: 50,
      });
      expect(timedOut.timedOut).toBe(true);
    } finally {
      process.env.PATH = previousPath;
      await rm(directory, { recursive: true, force: true });
    }
  });
});
