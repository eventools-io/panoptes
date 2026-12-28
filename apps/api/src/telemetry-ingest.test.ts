import { randomUUID } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { createApp, type RequestLogLine } from './app.js';
import { startServer } from './server.js';

async function seedTokens(db: Sql, now: Date) {
  const adminId = randomUUID();
  await db`
    insert into accounts (id, email, role, display_name)
    values (${adminId}, ${`${adminId}@example.test`}, 'admin', 'Telemetry Admin')`;

  const expiresAt = new Date(now.getTime() + 3_600_000);

  const runTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
    values (${adminId}, 'run-tok', ${runTok.hash}, ${runTok.prefix}, array['run']::text[], ${expiresAt})`;

  const readTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
    values (${adminId}, 'read-tok', ${readTok.hash}, ${readTok.prefix}, array['read']::text[], ${expiresAt})`;

  const collectorTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at, collector)
    values (${adminId}, 'collector-tok', ${collectorTok.hash}, ${collectorTok.prefix}, array['run']::text[], ${expiresAt}, 'northwind-edge')`;

  const ciTok = mintToken();
  await db`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at, ci)
    values (
      ${adminId},
      'ci-tok',
      ${ciTok.hash},
      ${ciTok.prefix},
      array['run']::text[],
      ${expiresAt},
      ${db.json({ purpose: 'report', repository: 'demo/api-service', workspace: 'default', branch: 'main' })}
    )`;

  return {
    run: `Bearer ${runTok.token}`,
    read: `Bearer ${readTok.token}`,
    collector: `Bearer ${collectorTok.token}`,
    ci: `Bearer ${ciTok.token}`,
  };
}

describe('HTTP telemetry ingest endpoints', () => {
  it('ingests SIEM NDJSON+gzip, EDR JSON+NDJSON, and EDR heartbeats with auth, pinning, limits, 405/413/415, and audit logging', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-20T12:00:00.000Z');
      const logs: RequestLogLine[] = [];
      const service = await startServer({
        db,
        log: (line) => logs.push(line),
        hostname: '127.0.0.1',
        port: 0,
        now: () => now,
      });
      const origin = `http://127.0.0.1:${service.port}`;
      const tokens = await seedTokens(db, now);

      try {
        // 1. Method enforcement (405)
        for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
          const res = await fetch(origin + path, { method: 'GET' });
          expect(res.status).toBe(405);
          expect(res.headers.get('cache-control')).toBe('no-store');
        }

        // 2. Auth enforcement (401 unauthenticated, 403 read/ci token)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ records: [] }),
            })
          ).status
        ).toBe(401);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.read, 'content-type': 'application/json' },
              body: JSON.stringify({ records: [] }),
            })
          ).status
        ).toBe(403);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.ci, 'content-type': 'application/json' },
              body: JSON.stringify({ events: [] }),
            })
          ).status
        ).toBe(403);

        // 3. Unsupported Content-Type and Content-Encoding (415)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/xml' },
              body: '<log/>',
            })
          ).status
        ).toBe(415);

        expect(
          (
            await fetch(`${origin}/v1/edr/heartbeat`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/json',
                'content-encoding': 'gzip',
              },
              body: gzipSync(Buffer.from('{}')),
            })
          ).status
        ).toBe(415);

        // 4. Oversize body and gzip decompression bomb protection (413)
        const bigHeartbeat = JSON.stringify({
          sensor_key: 's1',
          producer: 'panoptes_ebpf',
          hostname: 'host.example.com',
          sensor_version: '1.0.0',
          labels: { pad: 'a'.repeat(70_000) },
        });
        expect(
          (
            await fetch(`${origin}/v1/edr/heartbeat`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: bigHeartbeat,
            })
          ).status
        ).toBe(413);

        // Gzip bomb expanding past 5 MiB EDR limit (highly compressible zeros/spaces)
        const edrBomb = gzipSync(Buffer.alloc(6 * 1024 * 1024, 0x20));
        expect(edrBomb.byteLength).toBeLessThan(100_000);
        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: {
                authorization: tokens.run,
                'content-type': 'application/x-ndjson',
                'content-encoding': 'gzip',
              },
              body: edrBomb,
            })
          ).status
        ).toBe(413);

        // 4b. Control chars, NUL bytes, and lone surrogates in source_name / sensor_key return clean HTTP 400 (never 503)
        expect(
          (
            await fetch(`${origin}/v1/siem/ingest?source_name=waf%00stream`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                records: ['CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked'],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                source_name: 'waf\u0000stream',
                records: ['CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked'],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/siem/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: '{"source_name":"waf\\uD800stream","records":["CEF:0|Northwind|EdgeWAF|1.0|100|SQLi|8|src=203.0.113.56 act=blocked"]}',
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest?sensor_key=node%0001`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                events: [
                  {
                    producer: 'panoptes_ebpf',
                    event_kind: 'process_exec',
                    host: 'edge-01.example.com',
                    observed_at: now.toISOString(),
                    pid: 10,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    comm: 'sh',
                  },
                ],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: JSON.stringify({
                sensor_key: 'node\n01',
                events: [
                  {
                    producer: 'panoptes_ebpf',
                    event_kind: 'process_exec',
                    host: 'edge-01.example.com',
                    observed_at: now.toISOString(),
                    pid: 10,
                    ppid: 1,
                    uid: 0,
                    gid: 0,
                    comm: 'sh',
                  },
                ],
              }),
            })
          ).status
        ).toBe(400);

        expect(
          (
            await fetch(`${origin}/v1/edr/ingest`, {
              method: 'POST',
              headers: { authorization: tokens.run, 'content-type': 'application/json' },
              body: `{"sensor_key":"node\\uD80001","events":[{"producer":"panoptes_ebpf","event_kind":"process_exec","host":"edge-01.example.com","observed_at":"${now.toISOString()}","pid":10,"ppid":1,"uid":0,"gid":0,"comm":"sh"}]}`,
            })
          ).status
        ).toBe(400);

        // 5. Collector token pins sensor_key namespace on /v1/edr/heartbeat
        const hbRes = await fetch(`${origin}/v1/edr/heartbeat`, {
          method: 'POST',
          headers: { authorization: tokens.collector, 'content-type': 'application/json' },
          body: JSON.stringify({
            sensor_key: 'node-01',
            producer: 'panoptes_ebpf',
            hostname: 'edge-01.example.com',
            os_kernel: '6.8.0',
            arch: 'amd64',
            sensor_version: '1.4.0',
            status: 'online',
            ebpf_programs: ['sched_process_exec'],
          }),
        });
        expect(hbRes.status).toBe(200);
        const hbBody = (await hbRes.json()) as { sensor_key: string; status: string };
        expect(hbBody.sensor_key).toBe('northwind-edge:node-01');
        expect(hbBody.status).toBe('online');

        // 6. Gzipped NDJSON ingest on /v1/siem/ingest with collector source_name pinning
        const ndjsonLines = [
          JSON.stringify({
            RayID: 'ray-http-001',
            EdgeStartTimestamp: new Date(now.getTime() - 10_000).toISOString(),
            ClientIP: '203.0.113.55',
            ClientRequestHost: 'api.example.com',
            ClientRequestMethod: 'GET',
            ClientRequestURI: '/.env',
            EdgeResponseStatus: 403,
            FirewallMatchesActions: ['block'],
            FirewallMatchesRuleIDs: ['waf-probe-01'],
          }),
          'CEF:0|Northwind|EdgeWAF|1.0|100|SQLi Blocked|8|src=203.0.113.56 dst=198.51.100.2 act=blocked',
        ].join('\n');

        const siemRes = await fetch(`${origin}/v1/siem/ingest?source_name=waf-stream`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/x-ndjson',
            'content-encoding': 'gzip',
          },
          body: gzipSync(Buffer.from(ndjsonLines, 'utf8')),
        });
        expect(siemRes.status).toBe(200);
        const siemBody = (await siemRes.json()) as {
          received: number;
          accepted: number;
          inserted: number;
        };
        expect(siemBody.received).toBe(2);
        expect(siemBody.accepted).toBe(2);
        expect(siemBody.inserted).toBe(2);

        const storedSiem = await db<{ source_name: string }[]>`
          select source_name from public.siem_events order by id`;
        expect(storedSiem.every((row) => row.source_name.startsWith('northwind-edge:'))).toBe(true);

        // 7. NDJSON ingest on /v1/edr/ingest triggers deterministic detection
        const edrNdjson = [
          JSON.stringify({
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'edge-01.example.com',
            observed_at: new Date(now.getTime() - 20_000).toISOString(),
            pid: 300,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: 'node',
            exe: '/usr/bin/node',
          }),
          JSON.stringify({
            producer: 'panoptes_ebpf',
            event_kind: 'process_exec',
            host: 'edge-01.example.com',
            observed_at: new Date(now.getTime() - 10_000).toISOString(),
            pid: 301,
            ppid: 300,
            uid: 1000,
            gid: 1000,
            comm: 'sh',
            exe: '/bin/sh',
            cmdline: 'sh -c id',
          }),
        ].join('\n');

        const edrRes = await fetch(`${origin}/v1/edr/ingest?sensor_key=node-01`, {
          method: 'POST',
          headers: {
            authorization: tokens.collector,
            'content-type': 'application/x-ndjson',
          },
          body: edrNdjson,
        });
        expect(edrRes.status).toBe(200);
        const edrBody = (await edrRes.json()) as {
          inserted: number;
          detections_upserted: number;
        };
        expect(edrBody.inserted).toBe(2);
        expect(edrBody.detections_upserted).toBeGreaterThanOrEqual(1);

        // 8. Verify request logs classify all 3 routes under surface='api' and audit_log recorded them
        expect(logs.some((line) => line.surface === 'api' && line.status === 200)).toBe(true);
        const audits = await db<{ capability: string; outcome: string }[]>`
          select capability, outcome from audit_log
          where capability in ('siem.ingest', 'edr.ingest', 'edr.heartbeat')
          order by id`;
        expect(audits).toEqual(
          expect.arrayContaining([
            { capability: 'edr.heartbeat', outcome: 'ok' },
            { capability: 'siem.ingest', outcome: 'ok' },
            { capability: 'edr.ingest', outcome: 'ok' },
            { capability: 'siem.ingest', outcome: 'denied' },
            { capability: 'edr.ingest', outcome: 'denied' },
          ])
        );
      } finally {
        await service.stop(500);
      }
    }));

  it('enforces separated listener guards: allows clientsOnly and blocks public gateway and OIDC browser listeners', () =>
    withRuntimeTestDb(async (db) => {
      const now = new Date('2026-12-20T12:00:00.000Z');
      const tokens = await seedTokens(db, now);
      const baseMcp = {
        publicUrl: new URL('https://desk.example.com'),
        allowedOrigins: [] as readonly string[],
        port: () => 8787,
      };

      // A. clientsOnly listener MUST allow /v1/siem/ingest, /v1/edr/ingest, /v1/edr/heartbeat
      const clientApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: { ...baseMcp, publicUrl: new URL('http://127.0.0.1:8787') },
        clientsOnly: { browserOrigin: 'https://desk.example.com' },
      });

      const clientHb = await clientApp.fetch(
        new Request('http://127.0.0.1:8787/v1/edr/heartbeat', {
          method: 'POST',
          headers: {
            host: '127.0.0.1:8787',
            authorization: tokens.run,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            sensor_key: 'private-listener-sensor',
            producer: 'panoptes_ebpf',
            hostname: 'internal.example.com',
            sensor_version: '1.0.0',
          }),
        })
      );
      expect(clientHb.status).toBe(200);

      // B. Public gateway (Cloudflare Access) listener MUST block all 3 telemetry intake paths
      const gatewayApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: baseMcp,
        cloudflare: {
          verify: () =>
            Promise.resolve({
              email: 'admin@example.com',
              subject: 'sub-1',
              issuedAt: new Date(now.getTime() - 10_000),
              expiresAt: new Date(now.getTime() + 60_000),
            }),
        },
      });

      for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
        const res = await gatewayApp.fetch(
          new Request(`https://desk.example.com${path}`, {
            method: 'POST',
            headers: {
              host: 'desk.example.com',
              'content-type': 'application/json',
            },
            body: '{}',
          })
        );
        expect(res.status).toBe(403);
      }

      // C. Public OIDC listener with separated clientPort MUST block all 3 telemetry intake paths
      const oidcApp = createApp({
        db,
        now: () => now,
        log: () => {},
        mcp: baseMcp,
        clientPort: 8788,
        oidc: {
          label: 'Example IdP',
          issuer: 'https://idp.example.com',
          startAuthorization: () =>
            Promise.resolve({
              authorizeUrl: 'https://idp.example.com/auth',
              cookieValue: 'sealed-state',
            }),
          completeCallback: () => Promise.resolve({ refused: 'missing_state' }),
        },
      });

      for (const path of ['/v1/siem/ingest', '/v1/edr/ingest', '/v1/edr/heartbeat']) {
        const res = await oidcApp.fetch(
          new Request(`https://desk.example.com${path}`, {
            method: 'POST',
            headers: {
              host: 'desk.example.com',
              'content-type': 'application/json',
            },
            body: '{}',
          })
        );
        expect(res.status).toBe(403);
      }
    }));
});
