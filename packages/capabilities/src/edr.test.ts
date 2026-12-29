import { untrusted } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  edrCapabilities,
  edrDetectionViewSchema,
  edrEventViewSchema,
  edrHeartbeatOutputSchema,
  edrIngestOutputSchema,
  edrSensorViewSchema,
  sanitizeEdrJsonObject,
} from './edr.js';
import { invokeWith } from './invoke.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

function toReferenceOutputSchema(schema: z.ZodType) {
  return z.toJSONSchema(schema, {
    io: 'output',
    unrepresentable({ zodSchema }) {
      if (zodSchema instanceof z.ZodDate) return { type: 'string', format: 'date-time' };
      return 'throw';
    },
  });
}

describe('EDR capabilities', () => {
  it('passes reference JSON schema serialization and hygiene rules for all EDR capabilities', () => {
    for (const cap of edrCapabilities) {
      const inputJson = JSON.stringify(z.toJSONSchema(cap.input, { io: 'input' }));
      const outputJson = JSON.stringify(toReferenceOutputSchema(cap.output));
      const combined = `${cap.name}\n${cap.title}\n${cap.description}\n${inputJson}\n${outputJson}`;

      expect(
        /"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(combined)
      ).toBe(false);
      expect(
        /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(combined)
      ).toBe(false);
      expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(combined)).toBe(false);
    }

    expect(edrCapabilities.map((c) => c.name)).toEqual([
      'edr.heartbeat',
      'edr.ingest',
      'edr.sensors_list',
      'edr.detections_list',
      'edr.detection_update',
      'edr.events_search',
    ]);
  });

  it('records sensor heartbeats, lists fleet counts, and wraps untrusted sensor metadata', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000011', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000012', ['read']), NOW);

      await expectCode(
        invokeWith(edrCapabilities, readCtx, 'edr.heartbeat', {
          sensor_key: 'prod-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-node-01.example.com',
          sensor_version: '1.2.0',
        }),
        'forbidden'
      );

      const hb1 = edrHeartbeatOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
          sensor_key: 'prod-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-node-01.example.com',
          os_kernel: '6.8.0-45-generic',
          arch: 'amd64',
          sensor_version: '1.2.0',
          status: 'online',
          ebpf_programs: ['sched_process_exec', 'tcp_v4_connect'],
          events_ingested: 1200,
          events_dropped: 2,
          labels: { cluster: 'northwind-prod', env: 'production' },
        })
      );
      expect(hb1.sensor_key).toBe('prod-node-01');
      expect(hb1.status).toBe('online');

      await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
        sensor_key: 'prod-node-02',
        producer: 'tetragon',
        hostname: 'worker-node-02.example.com',
        arch: 'arm64',
        sensor_version: '1.1.0',
        status: 'degraded',
        events_ingested: 300,
      });

      await invokeWith(edrCapabilities, runCtx, 'edr.heartbeat', {
        sensor_key: 'prod-node-03',
        producer: 'falco',
        hostname: 'batch-node-03.example.com',
        sensor_version: '0.38.0',
        status: 'offline',
        events_ingested: 50,
      });

      const list = z
        .object({
          items: z.array(edrSensorViewSchema),
          online_count: z.int(),
          degraded_count: z.int(),
          offline_count: z.int(),
          total_events_ingested: z.string(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', {}));

      expect(list.online_count).toBe(1);
      expect(list.degraded_count).toBe(1);
      expect(list.offline_count).toBe(1);
      expect(list.total_events_ingested).toBe('1550');
      expect(list.items).toHaveLength(3);

      const first = list.items.find((s) => s.sensor_key === 'prod-node-01');
      expect(first?.hostname).toEqual(untrusted('api-node-01.example.com'));
      expect(first?.os_kernel).toEqual(untrusted('6.8.0-45-generic'));
      expect(first?.events_ingested).toBe('1200');

      const filtered = z
        .object({
          items: z.array(edrSensorViewSchema),
          online_count: z.int(),
          degraded_count: z.int(),
          offline_count: z.int(),
          total_events_ingested: z.string(),
        })
        .parse(
          await invokeWith(edrCapabilities, readCtx, 'edr.sensors_list', {
            producer: 'tetragon',
            status: 'degraded',
          })
        );
      expect(filtered.items).toHaveLength(1);
      expect(filtered.items[0]?.sensor_key).toBe('prod-node-02');
    }));

  it('ingests multi-producer EDR batches, deduplicates, correlates open findings, lists detections, promotes to case, and searches events', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'admin' });
      const triageCtx = ctxFor(
        db,
        { kind: 'account', id: accountId, scopes: ['read', 'triage', 'run', 'admin'] },
        NOW
      );
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000022', ['read']), NOW);

      // Seed a matching open finding for runtime-to-finding correlation via image_digest.
      const imageDigest = 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const [asset] = await db<{ id: string }[]>`
        insert into assets (key, name, kind, attrs)
        values (
          'demo-api-service-image',
          'demo/api-service',
          'container_image',
          ${db.json({ image_digest: imageDigest, host: 'api-pod-01.example.com' })}
        )
        returning id`;
      const [finding] = await db<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status, evidence)
        values (
          ${asset!.id}::uuid,
          'fp-runtime-rce-001',
          'scanner',
          'panoptes_rce_command_injection',
          'high',
          'Command injection in API endpoint',
          'open',
          ${db.json({ image_digest: imageDigest, host: 'api-pod-01.example.com' })}
        )
        returning id`;

      const hb = edrHeartbeatOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.heartbeat', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          hostname: 'api-pod-01.example.com',
          sensor_version: '1.0.0',
        })
      );

      const t1 = new Date(NOW.getTime() - 120_000).toISOString();
      const t2 = new Date(NOW.getTime() - 60_000).toISOString();
      const batchEvents = [
        {
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          host: 'api-pod-01.example.com',
          observed_at: t1,
          severity: 'info',
          pid: 100,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: 'node',
          exe: '/usr/bin/node',
          cmdline: 'node server.js',
          container_id: 'ctr-demo-01',
          image_digest: imageDigest,
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          host: 'api-pod-01.example.com',
          observed_at: t2,
          severity: 'high',
          pid: 205,
          ppid: 100,
          uid: 1000,
          gid: 1000,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline: 'sh -c curl http://169.254.169.254/latest/meta-data/',
          container_id: 'ctr-demo-01',
          image_digest: imageDigest,
        },
        { invalid: 'malformed-record' },
      ];

      const ingestRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.ingest', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          events: batchEvents,
        })
      );

      expect(ingestRes.received).toBe(3);
      expect(ingestRes.accepted).toBe(2);
      expect(ingestRes.inserted).toBe(2);
      expect(ingestRes.duplicates).toBe(0);
      expect(ingestRes.rejected).toBe(1);
      expect(ingestRes.detections_upserted).toBeGreaterThanOrEqual(1);
      expect(ingestRes.runtime_finding_links).toBeGreaterThanOrEqual(1);

      // Re-ingesting the exact same batch deduplicates cleanly in PostgreSQL.
      const dupRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, triageCtx, 'edr.ingest', {
          sensor_key: 'ebpf-node-01',
          producer: 'panoptes_ebpf',
          events: batchEvents.slice(0, 2),
        })
      );
      expect(dupRes.inserted).toBe(0);
      expect(dupRes.duplicates).toBe(2);

      // Verify edr.detections_list returns structured untrusted process_chain and linked_finding_id.
      const detections = z
        .object({
          items: z.array(edrDetectionViewSchema),
          open_count: z.int(),
          critical_high_count: z.int(),
          runtime_linked_count: z.int(),
        })
        .parse(await invokeWith(edrCapabilities, readCtx, 'edr.detections_list', {}));

      expect(detections.open_count).toBeGreaterThanOrEqual(1);
      expect(detections.critical_high_count).toBeGreaterThanOrEqual(1);
      expect(detections.runtime_linked_count).toBeGreaterThanOrEqual(1);

      const webShellDet = detections.items.find((d) => d.rule_id === 'edr:web_or_db_spawns_shell');
      expect(webShellDet).toBeDefined();
      expect(webShellDet?.sensor_id).toBe(hb.sensor_id);
      expect(webShellDet?.linked_finding_id).toBe(finding!.id);
      expect(webShellDet?.hostname).toEqual(untrusted('api-pod-01.example.com'));
      expect(webShellDet?.process_chain.length).toBeGreaterThanOrEqual(2);
      expect(webShellDet?.process_chain[0]?.comm).toEqual(untrusted('node'));
      expect(webShellDet?.process_chain[1]?.comm).toEqual(untrusted('sh'));

      // Read-only actor cannot update detections.
      await expectCode(
        invokeWith(edrCapabilities, readCtx, 'edr.detection_update', {
          id: webShellDet!.id,
          status: 'investigating',
        }),
        'forbidden'
      );

      // Triage actor promotes detection to a tracked Panoptes case.
      const promoted = z
        .object({
          id: z.guid(),
          status: z.string(),
          case_id: z.guid().nullable(),
        })
        .parse(
          await invokeWith(edrCapabilities, triageCtx, 'edr.detection_update', {
            id: webShellDet!.id,
            status: 'investigating',
            promote_to_case: true,
          })
        );
      expect(promoted.status).toBe('investigating');
      expect(promoted.case_id).not.toBeNull();

      // Promoting again reuses the existing case_id idempotently.
      const rePromoted = z
        .object({
          id: z.guid(),
          status: z.string(),
          case_id: z.guid().nullable(),
        })
        .parse(
          await invokeWith(edrCapabilities, triageCtx, 'edr.detection_update', {
            id: webShellDet!.id,
            status: 'mitigated',
            promote_to_case: true,
          })
        );
      expect(rePromoted.case_id).toBe(promoted.case_id);
      expect(rePromoted.status).toBe('mitigated');

      // Verify partition-pruned edr.events_search returns untrusted telemetry rows.
      const eventsRes = z.object({ items: z.array(edrEventViewSchema) }).parse(
        await invokeWith(edrCapabilities, readCtx, 'edr.events_search', {
          hostname: 'api-pod-01.example.com',
          event_kind: 'process_exec',
          limit: 10,
        })
      );
      expect(eventsRes.items).toHaveLength(2);
      expect(eventsRes.items[0]?.comm).toEqual(untrusted('sh'));

      // Invalid time ordering fails with invalid_input.
      await expectCode(
        invokeWith(edrCapabilities, ctxFor(db, SYSTEM, NOW), 'edr.events_search', {
          since: NOW.toISOString(),
          until: new Date(NOW.getTime() - 60_000).toISOString(),
        }),
        'invalid_input'
      );
    }));

  it('supports bpf_load, io_uring_setup, and userfaultfd kernel event kinds in edr.ingest and edr.events_search', () =>
    withRuntimeTestDb(async (db) => {
      const runCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000025', ['run']), NOW);
      const readCtx = ctxFor(db, tokenActor('00000000-0000-4000-8000-000000000026', ['read']), NOW);

      const kernelEvents = [
        {
          producer: 'panoptes_ebpf',
          event_kind: 'bpf_load',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 90_000).toISOString(),
          severity: 'high',
          pid: 3101,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'loader',
          exe: '/tmp/loader',
          syscall: 'bpf',
          container_id: 'ctr-k8s-escape-01',
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'io_uring_setup',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 60_000).toISOString(),
          severity: 'high',
          pid: 3102,
          ppid: 3101,
          uid: 0,
          gid: 0,
          comm: 'ring_worker',
          exe: '/tmp/ring_worker',
          syscall: 'io_uring_setup',
          container_id: 'ctr-k8s-escape-01',
        },
        {
          producer: 'panoptes_ebpf',
          event_kind: 'userfaultfd',
          host: 'kernel-node-01.example.com',
          observed_at: new Date(NOW.getTime() - 30_000).toISOString(),
          severity: 'high',
          pid: 3103,
          ppid: 3101,
          uid: 1000,
          gid: 1000,
          comm: 'uffd_race',
          exe: '/tmp/uffd_race',
          syscall: 'userfaultfd',
          container_id: 'ctr-k8s-escape-01',
        },
      ];

      const ingestRes = edrIngestOutputSchema.parse(
        await invokeWith(edrCapabilities, runCtx, 'edr.ingest', {
          producer: 'panoptes_ebpf',
          events: kernelEvents,
        })
      );
      expect(ingestRes.accepted).toBe(3);
      expect(ingestRes.inserted).toBe(3);
      expect(ingestRes.detections_upserted).toBeGreaterThanOrEqual(1);

      for (const kind of ['bpf_load', 'io_uring_setup', 'userfaultfd'] as const) {
        const res = z.object({ items: z.array(edrEventViewSchema) }).parse(
          await invokeWith(edrCapabilities, readCtx, 'edr.events_search', {
            hostname: 'kernel-node-01.example.com',
            event_kind: kind,
          })
        );
        expect(res.items).toHaveLength(1);
        expect(res.items[0]?.event_kind).toBe(kind);
      }
    }));

  it('strips __proto__, constructor, and prototype keys in sanitizeEdrJsonObject without prototype pollution', () => {
    const hostile = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"bad":2},"__pro\\u0000to__":{"Sneaky":1},"nested":{"__proto__":{"deep":true},"ok":"yes"},"safe":"value"}'
    ) as Record<string, unknown>;
    const cleaned = sanitizeEdrJsonObject(hostile);
    expect(Object.getPrototypeOf(cleaned)).toBe(Object.prototype);
    expect(Object.keys(cleaned)).toEqual(['nested', 'safe']);
    expect(cleaned.safe).toBe('value');
    expect(Object.keys(cleaned.nested as Record<string, unknown>)).toEqual(['ok']);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(({} as Record<string, unknown>).deep).toBeUndefined();
  });
});
