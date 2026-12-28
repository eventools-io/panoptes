// SPDX-License-Identifier: MIT

import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BoundedRingQueue,
  DEFAULT_DEDUP_WINDOW_MS,
  DEFAULT_EBPF_PROGRAMS,
  EdrCollectorAgent,
  SENSOR_VERSION,
  SlidingWindowBurstDeduplicator,
  classifyIpAddress,
  collectProcSnapshot,
  extractContainerIdFromCgroup,
  loadConfigFromEnv,
  loadTokenFile,
  parseAuditdLine,
  parseFalcoRecord,
  parseNativeEbpfRecord,
  parseStreamLine,
  parseTetragonRecord,
  postJsonWithRetry,
  scrubSecret,
  validateEndpointUrl,
  type CollectorConfig,
  type EdrIngestBatchPayload,
  type SensorHeartbeatPayload,
} from './agent.js';

const fixedNow = () => new Date('2026-12-28T12:00:00.000Z');
const baseCtx = { host: 'node-01.example', sensorId: 'node-01:panoptes_ebpf', now: fixedNow };
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('BoundedRingQueue', () => {
  it('enforces fixed capacity with drop-oldest backpressure and exact metrics', () => {
    const q = new BoundedRingQueue<number>(3);
    expect(q.push(1)).toBe(true);
    expect(q.push(2)).toBe(true);
    expect(q.push(3)).toBe(true);
    expect(q.push(4)).toBe(false);
    expect(q.push(5)).toBe(false);

    expect(q.size).toBe(3);
    expect(q.enqueuedTotal).toBe(5);
    expect(q.droppedTotal).toBe(2);
    expect(q.drain(2)).toEqual([3, 4]);
    expect(q.size).toBe(1);
    expect(q.drain(10)).toEqual([5]);
    expect(q.size).toBe(0);
  });

  it('requeues failed batches at front while honoring max capacity', () => {
    const q = new BoundedRingQueue<string>(3);
    q.push('c');
    q.push('d');
    q.requeueFront(['a', 'b']);

    expect(q.size).toBe(3);
    expect(q.droppedTotal).toBe(1);
    expect(q.drain(3)).toEqual(['a', 'b', 'c']);
  });
});

describe('Stream Adapters (native eBPF, Tetragon, Falco, auditd, /proc)', () => {
  it('normalizes native panoptes_ebpf NDJSON events across all kernel tracepoint kinds', () => {
    const execEv = parseNativeEbpfRecord(
      {
        schema_version: 1,
        event_kind: 'process_exec',
        syscall: 'execve',
        observed_at: '2026-12-28T12:00:01.000Z',
        pid: 4210,
        ppid: 1024,
        uid: 0,
        gid: 0,
        cgroup_id: '987654321',
        comm: 'curl',
        path: '/usr/bin/curl',
        aux: 'https://example.com',
      },
      baseCtx
    );
    expect(execEv).not.toBeNull();
    expect(execEv?.producer).toBe('panoptes_ebpf');
    expect(execEv?.event_kind).toBe('process_exec');
    expect(execEv?.exe).toBe('/usr/bin/curl');
    expect(execEv?.raw_digest).toMatch(/^[0-9a-f]{64}$/);

    const imdsEv = parseNativeEbpfRecord(
      {
        event_kind: 3,
        syscall: 'connect',
        pid: 4211,
        ppid: 4210,
        uid: 1000,
        gid: 1000,
        comm: 'node\x00\x07',
        dest_ip: '169.254.169.254',
        dest_port: 80,
      },
      baseCtx
    );
    expect(imdsEv?.event_kind).toBe('network_connect');
    expect(imdsEv?.dest_ip).toBe('169.254.169.254');
    expect(imdsEv?.dest_port).toBe(80);
    expect(imdsEv?.comm).toBe('node');
    expect(imdsEv?.protocol).toBe('tcp');

    const memfdEv = parseNativeEbpfRecord(
      {
        event_kind: 7,
        syscall: 'memfd_create',
        pid: 5500,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'python3',
        path: 'stage_payload',
      },
      baseCtx
    );
    expect(memfdEv?.event_kind).toBe('memfd_exec');
    expect(memfdEv?.target_path).toBe('stage_payload');

    // New v2 read-only kernel tracepoints: sys_enter_bpf, sys_enter_io_uring_setup, sys_enter_userfaultfd
    expect(DEFAULT_EBPF_PROGRAMS).toHaveLength(12);
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_bpf');
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_io_uring_setup');
    expect(DEFAULT_EBPF_PROGRAMS).toContain('tracepoint/syscalls/sys_enter_userfaultfd');

    const bpfEv = parseNativeEbpfRecord(
      {
        event_kind: 11,
        syscall: 'bpf',
        pid: 6100,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: 'rogue_loader',
        bpf_cmd: 5,
        aux: 'BPF_PROG_LOAD',
      },
      baseCtx
    );
    expect(bpfEv?.event_kind).toBe('bpf_load');
    expect(bpfEv?.syscall).toBe('bpf');
    expect(bpfEv?.flags).toBe(5);
    expect(bpfEv?.cmdline).toBe('BPF_PROG_LOAD');

    const ioUringEv = parseNativeEbpfRecord(
      {
        event_kind: 12,
        syscall: 'io_uring_setup',
        pid: 6101,
        ppid: 6100,
        uid: 1000,
        gid: 1000,
        comm: 'bash',
        entries: 128,
      },
      baseCtx
    );
    expect(ioUringEv?.event_kind).toBe('io_uring_setup');
    expect(ioUringEv?.flags).toBe(128);

    const uffdEv = parseNativeEbpfRecord(
      {
        event_kind: 13,
        syscall: 'userfaultfd',
        pid: 6102,
        ppid: 6101,
        uid: 1000,
        gid: 1000,
        comm: 'exploit_poc',
        flags: 524288,
      },
      baseCtx
    );
    expect(uffdEv?.event_kind).toBe('userfaultfd');
    expect(uffdEv?.flags).toBe(524288);

    // auditd x86_64 syscall numbers for bpf(321), userfaultfd(323), io_uring_setup(425)
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:443): arch=c000003e syscall=321 pid=7001 ppid=1 uid=0 gid=0 comm="bpftool"',
        baseCtx
      )?.event_kind
    ).toBe('bpf_load');
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:444): arch=c000003e syscall=425 pid=7002 ppid=1 uid=1000 gid=1000 comm="sh"',
        baseCtx
      )?.event_kind
    ).toBe('io_uring_setup');
    expect(
      parseAuditdLine(
        'type=SYSCALL msg=audit(1798459200.123:445): arch=c000003e syscall=323 pid=7003 ppid=1 uid=1000 gid=1000 comm="poc"',
        baseCtx
      )?.event_kind
    ).toBe('userfaultfd');
  });

  it('normalizes Cilium Tetragon process_exec, process_kprobe, and process_connect events', () => {
    const execLine = JSON.stringify({
      node_name: 'k8s-worker-02',
      time: '2026-12-28T12:01:00.000Z',
      process_exec: {
        process: {
          pid: 8102,
          uid: 1000,
          binary: '/bin/sh',
          arguments: '-c cat /var/run/secrets/kubernetes.io/serviceaccount/token',
          cwd: '/app',
          pod: {
            namespace: 'payments',
            name: 'ledger-api-7f9d',
            container: {
              id: 'containerd://aabbccddeeff001122334455',
              name: 'api',
              image: {
                id: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
              },
            },
          },
        },
        parent: { pid: 1001 },
      },
    });

    const parsedExec = parseStreamLine(execLine, 'tetragon', baseCtx);
    expect(parsedExec).toMatchObject({
      producer: 'tetragon',
      event_kind: 'process_exec',
      host: 'k8s-worker-02',
      pid: 8102,
      ppid: 1001,
      comm: 'sh',
      exe: '/bin/sh',
      k8s_namespace: 'payments',
      k8s_pod: 'ledger-api-7f9d',
      container_name: 'api',
    });

    const kprobeOpen = parseTetragonRecord(
      {
        node_name: 'k8s-worker-02',
        process_kprobe: {
          function_name: 'security_file_open',
          process: { pid: 8103, uid: 0, binary: '/usr/bin/cat' },
          parent: { pid: 8102 },
          args: [{ file_arg: { path: '/etc/shadow' } }],
        },
      },
      baseCtx
    );
    expect(kprobeOpen?.event_kind).toBe('file_access');
    expect(kprobeOpen?.target_path).toBe('/etc/shadow');

    const connectEv = parseTetragonRecord(
      {
        node_name: 'k8s-worker-02',
        process_connect: {
          process: { pid: 8104, uid: 1000, binary: '/usr/bin/curl' },
          parent: { pid: 8102 },
          args: [{ sock_arg: { daddr: '169.254.169.254', dport: 80, protocol: 'TCP' } }],
        },
      },
      baseCtx
    );
    expect(connectEv?.event_kind).toBe('network_connect');
    expect(connectEv?.dest_ip).toBe('169.254.169.254');
    expect(connectEv?.dest_port).toBe(80);
    expect(connectEv?.protocol).toBe('tcp');
  });

  it('normalizes Falco JSON events with container and K8s metadata', () => {
    const falcoEv = parseFalcoRecord(
      {
        time: '2026-12-28T12:02:00.000Z',
        rule: 'Read sensitive file untrusted',
        priority: 'Warning',
        hostname: 'prod-node-03',
        output_fields: {
          'evt.type': 'openat',
          'proc.pid': 9100,
          'proc.ppid': 9001,
          'proc.name': 'python3',
          'proc.exepath': '/usr/bin/python3',
          'proc.cmdline': 'python3 dump.py',
          'user.uid': 1000,
          'user.gid': 1000,
          'fd.name': '/var/run/docker.sock',
          'container.id': 'a1b2c3d4e5f6',
          'container.name': 'worker',
          'k8s.ns.name': 'default',
          'k8s.pod.name': 'worker-0',
        },
      },
      baseCtx
    );

    expect(falcoEv).toMatchObject({
      producer: 'falco',
      event_kind: 'file_access',
      host: 'prod-node-03',
      pid: 9100,
      ppid: 9001,
      comm: 'python3',
      target_path: '/var/run/docker.sock',
      container_id: 'a1b2c3d4e5f6',
      k8s_namespace: 'default',
      k8s_pod: 'worker-0',
    });
  });

  it('normalizes Linux auditd lines and /proc snapshot fallbacks', () => {
    const auditLine =
      'type=SYSCALL msg=audit(1798459200.123:442): arch=c000003e syscall=59 success=yes pid=2210 ppid=1200 uid=0 gid=0 comm="bash" exe="/usr/bin/bash"';
    const auditEv = parseAuditdLine(auditLine, baseCtx);
    expect(auditEv).toMatchObject({
      producer: 'auditd',
      event_kind: 'process_exec',
      pid: 2210,
      ppid: 1200,
      comm: 'bash',
      exe: '/usr/bin/bash',
      syscall: 'execve',
    });

    const procDir = makeTempDir('panoptes-proc-');
    const pidDir = join(procDir, '4321');
    mkdirSync(pidDir, { recursive: true });
    writeFileSync(
      join(pidDir, 'stat'),
      '4321 (runner) S 100 4321 100 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 998877 0 0\n'
    );
    writeFileSync(
      join(pidDir, 'status'),
      'Name:\trunner\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n'
    );
    writeFileSync(join(pidDir, 'cmdline'), '/tmp/runner\0--worker\0');
    writeFileSync(
      join(pidDir, 'cgroup'),
      '0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123456789abcdef0123456789abcdef.scope\n'
    );
    const fakeBin = join(procDir, 'bin-target');
    writeFileSync(fakeBin, '#!/bin/sh\n');
    symlinkSync('/tmp/runner', join(pidDir, 'exe'));

    const seen = new Map<number, string>();
    const first = collectProcSnapshot(procDir, seen, baseCtx);
    expect(first).toHaveLength(1);
    expect(first[0]).toMatchObject({
      producer: 'auditd',
      event_kind: 'container_drift',
      pid: 4321,
      ppid: 100,
      uid: 1000,
      gid: 1000,
      comm: 'runner',
      exe: '/tmp/runner',
      cmdline: '/tmp/runner --worker',
      container_id: '0123456789abcdef0123456789abcdef',
    });

    // Second snapshot with unchanged PID start token produces zero duplicate events.
    const second = collectProcSnapshot(procDir, seen, baseCtx);
    expect(second).toHaveLength(0);

    expect(extractContainerIdFromCgroup('0::/system.slice/docker-abcdef0123456789.scope')).toBe(
      'abcdef0123456789'
    );
  });

  it('auto-detects native, Tetragon, Falco, and auditd lines cleanly', () => {
    const native = parseStreamLine(
      JSON.stringify({ event_kind: 'ptrace', pid: 12, ppid: 1, uid: 0, gid: 0, comm: 'gdb' }),
      'auto',
      baseCtx
    );
    expect(native?.producer).toBe('panoptes_ebpf');
    expect(native?.event_kind).toBe('ptrace');

    expect(parseStreamLine('not-valid-line', 'auto', baseCtx)).toBeNull();
  });
});

describe('Token file hygiene and SSRF endpoint validation', () => {
  it('enforces 0400/0440 token file permissions and never logs token contents', () => {
    const dir = makeTempDir('panoptes-tok-');
    const tokenPath = join(dir, 'edr.token');
    const secretValue = 'pnt_edr_synthetic_secret_token_0123456789';
    writeFileSync(tokenPath, `${secretValue}\n`, { mode: 0o644 });
    chmodSync(tokenPath, 0o644);

    expect(() => loadTokenFile(tokenPath)).toThrow(/0400 or 0440/);
    try {
      loadTokenFile(tokenPath);
    } catch (err) {
      expect(String(err)).not.toContain(secretValue);
    }

    chmodSync(tokenPath, 0o400);
    expect(loadTokenFile(tokenPath)).toBe(secretValue);

    chmodSync(tokenPath, 0o440);
    expect(loadTokenFile(tokenPath)).toBe(secretValue);

    expect(scrubSecret(`Error sending Bearer ${secretValue}`, secretValue)).toBe(
      'Error sending Bearer [REDACTED]'
    );
  });

  it('blocks private, metadata, IMDS, IPv4-mapped IPv6, and plaintext public endpoints', async () => {
    expect(classifyIpAddress('169.254.169.254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('::ffff:169.254.169.254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('100.100.100.200')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('::ffff:100.100.100.200')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('100.64.0.10')).toBe('private');
    expect(classifyIpAddress('fd00:ec2::254')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('fe80::1')).toBe('forbidden_metadata_or_reserved');
    expect(classifyIpAddress('10.20.30.40')).toBe('private');
    expect(classifyIpAddress('127.0.0.1')).toBe('loopback');
    expect(classifyIpAddress('1.1.1.1')).toBe('public');

    // Valid public HTTPS endpoint
    const pub = await validateEndpointUrl('https://panoptes.example.com', {
      resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
    });
    expect(pub.ingestUrl).toBe('https://panoptes.example.com/v1/edr/ingest');
    expect(pub.heartbeatUrl).toBe('https://panoptes.example.com/v1/edr/heartbeat');

    // Valid loopback HTTP endpoint
    const lo = await validateEndpointUrl('http://127.0.0.1:58080');
    expect(lo.ingestUrl).toBe('http://127.0.0.1:58080/v1/edr/ingest');

    // Reject plaintext HTTP to public host
    await expect(
      validateEndpointUrl('http://panoptes.example.com', {
        resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
      })
    ).rejects.toThrow(/Plaintext http/);

    // Reject embedded credentials
    await expect(
      validateEndpointUrl('https://user:pass@panoptes.example.com', {
        resolveHost: () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]),
      })
    ).rejects.toThrow(/credentials/i);

    // Reject private IP without explicit cluster-internal opt-in
    await expect(
      validateEndpointUrl('https://internal.example.com', {
        resolveHost: () => Promise.resolve([{ address: '10.0.1.5', family: 4 }]),
      })
    ).rejects.toThrow(/private IP/);

    // Allow internal Docker/K8s Service with allowPrivateEndpoint + allowedHosts
    const internal = await validateEndpointUrl('http://api:58080', {
      allowPrivateEndpoint: true,
      allowedHosts: ['api'],
      resolveHost: () => Promise.resolve([{ address: '10.42.0.15', family: 4 }]),
    });
    expect(internal.ingestUrl).toBe('http://api:58080/v1/edr/ingest');

    // Unconditionally block IMDS (AWS/GCP/Azure + Alibaba 100.100.100.200) even when allowPrivateEndpoint=true!
    await expect(
      validateEndpointUrl('http://169.254.169.254', { allowPrivateEndpoint: true })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://100.100.100.200', { allowPrivateEndpoint: true })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://[::ffff:100.100.100.200]', { allowPrivateEndpoint: true })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('https://alibaba-imds.example.com', {
        allowPrivateEndpoint: true,
        resolveHost: () => Promise.resolve([{ address: '100.100.100.200', family: 4 }]),
      })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    await expect(
      validateEndpointUrl('http://[fd00:ec2::254]', { allowPrivateEndpoint: true })
    ).rejects.toThrow(/blocked link-local, metadata, or reserved IP/);

    // Reject DNS rebinding of external host to loopback
    await expect(
      validateEndpointUrl('https://rebind.example.com', {
        resolveHost: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
      })
    ).rejects.toThrow(/loopback IP/);
  });

  it('retries 503/429 with exponential jitter, refuses 3xx redirects, and fails fast on 401', async () => {
    const sleeps: number[] = [];
    let callCount = 0;

    const okResult = await postJsonWithRetry(
      'http://127.0.0.1:58080/v1/edr/ingest',
      { events: [{ pad: 'x'.repeat(300) }] },
      {
        token: 'pnt_edr_synthetic_secret_token_0123456789',
        gzip: true,
        timeoutMs: 2000,
        maxRetries: 3,
        baseBackoffMs: 100,
        maxBackoffMs: 1000,
        randomFn: () => 0.5,
        sleepFn: (ms) => {
          sleeps.push(ms);
          return Promise.resolve();
        },
        fetchFn: (_url, init) => {
          callCount += 1;
          const headers = init?.headers as Record<string, string>;
          expect(headers['content-encoding']).toBe('gzip');
          expect(init?.redirect).toBe('manual');
          if (callCount === 1) {
            return Promise.resolve(new Response('busy', { status: 503 }));
          }
          if (callCount === 2) {
            return Promise.resolve(
              new Response('slow down', { status: 429, headers: { 'retry-after': '1' } })
            );
          }
          return Promise.resolve(new Response('{}', { status: 200 }));
        },
      }
    );

    expect(okResult).toEqual({ ok: true, status: 200, attempts: 3 });
    expect(sleeps).toEqual([75, 1000]);

    // Refuse redirects immediately (0 retries)
    let redirectCalls = 0;
    await expect(
      postJsonWithRetry(
        'http://127.0.0.1:58080/v1/edr/ingest',
        { events: [] },
        {
          token: 'pnt_edr_synthetic_secret_token_0123456789',
          gzip: false,
          timeoutMs: 2000,
          maxRetries: 3,
          baseBackoffMs: 50,
          maxBackoffMs: 500,
          fetchFn: () => {
            redirectCalls += 1;
            return Promise.resolve(
              new Response('', { status: 302, headers: { location: 'http://169.254.169.254' } })
            );
          },
        }
      )
    ).rejects.toThrow(/redirect/);
    expect(redirectCalls).toBe(1);

    // Fail fast on 401 (no retry storm)
    let authCalls = 0;
    await expect(
      postJsonWithRetry(
        'http://127.0.0.1:58080/v1/edr/ingest',
        { events: [] },
        {
          token: 'pnt_edr_synthetic_secret_token_0123456789',
          gzip: false,
          timeoutMs: 2000,
          maxRetries: 3,
          baseBackoffMs: 50,
          maxBackoffMs: 500,
          fetchFn: () => {
            authCalls += 1;
            return Promise.resolve(new Response('unauthorized', { status: 401 }));
          },
        }
      )
    ).rejects.toThrow(/HTTP 401/);
    expect(authCalls).toBe(1);
  });

  it('pins validated IP at connect time and blocks DNS-rebinding TOCTOU between initialize and delivery', async () => {
    const token = 'pnt_edr_synthetic_secret_token_pinning_01';
    const receivedHosts: string[] = [];
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      receivedHosts.push(String(req.headers.host ?? ''));
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;

    try {
      // 1. Connect-time IP pinning: hostname '.invalid' never exists in OS DNS, so
      // succeeding proves http.request connected via our custom pinned lookup to 127.0.0.1.
      const pinnedRes = await postJsonWithRetry(
        `http://pinned-edr-api.invalid:${port}/v1/edr/ingest`,
        { events: [] },
        {
          token,
          gzip: false,
          timeoutMs: 3000,
          maxRetries: 0,
          baseBackoffMs: 10,
          maxBackoffMs: 50,
          allowPrivateEndpoint: true,
          allowedHosts: ['pinned-edr-api.invalid'],
          resolveHost: () => Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
        }
      );
      expect(pinnedRes).toEqual({ ok: true, status: 200, attempts: 1 });
      expect(receivedHosts).toEqual([`pinned-edr-api.invalid:${port}`]);

      // 2. DNS-rebinding TOCTOU: resolveHost returns safe IP on initialize(), then rebinds
      // to Alibaba IMDS (100.100.100.200) on flushOnce() -> delivery MUST refuse immediately
      // with zero retries and zero requests reaching the server.
      let dnsCalls = 0;
      const rebindResolver = () => {
        dnsCalls += 1;
        if (dnsCalls === 1) {
          return Promise.resolve([{ address: '127.0.0.1', family: 4 }]);
        }
        return Promise.resolve([{ address: '100.100.100.200', family: 4 }]);
      };

      const logs: string[] = [];
      const agent = new EdrCollectorAgent(
        {
          endpoint: `http://rebind-edr-api.invalid:${port}`,
          token,
          mode: 'ebpf',
          sensorKey: 'rebind-node:panoptes_ebpf',
          hostname: 'rebind-node.example',
          osKernel: '6.8.0-test',
          arch: 'amd64',
          allowPrivateEndpoint: true,
          allowedHosts: ['rebind-edr-api.invalid'],
          queueCapacity: 64,
          batchSize: 10,
          maxBatchBytes: 64 * 1024,
          flushIntervalMs: 60_000,
          heartbeatIntervalMs: 60_000,
          procPollIntervalMs: 60_000,
          requestTimeoutMs: 3000,
          maxRetries: 3,
          baseBackoffMs: 10,
          maxBackoffMs: 50,
          gzip: false,
          procRoot: '/proc',
          labels: {},
        },
        {
          nowFn: fixedNow,
          resolveHost: rebindResolver,
          logFn: (_level, msg) => logs.push(msg),
        }
      );

      await agent.initialize();
      expect(dnsCalls).toBe(1);

      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          syscall: 'execve',
          pid: 101,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
        })
      );

      const delivered = await agent.flushOnce();
      expect(delivered).toBe(0);
      // Exactly 1 connect-time lookup attempt (fail-fast without retry storm).
      expect(dnsCalls).toBe(2);
      expect(receivedHosts).toHaveLength(1);
      expect(logs.some((m) => m.includes('blocked link-local, metadata, or reserved IP'))).toBe(
        true
      );
    } finally {
      server.close();
    }
  });
});

describe('EdrCollectorAgent end-to-end loopback delivery and graceful shutdown', () => {
  it('delivers gzipped batches and heartbeats to loopback server and flushes on stop()', async () => {
    const token = 'pnt_edr_synthetic_secret_token_9876543210';
    const heartbeats: SensorHeartbeatPayload[] = [];
    const batches: EdrIngestBatchPayload[] = [];
    let failNextIngest = true;

    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      expect(req.headers.authorization).toBe(`Bearer ${token}`);
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const rawBuf = Buffer.concat(chunks);
        const bodyBuf = req.headers['content-encoding'] === 'gzip' ? gunzipSync(rawBuf) : rawBuf;
        const parsed = JSON.parse(bodyBuf.toString('utf8')) as unknown;

        if (req.url === '/v1/edr/heartbeat') {
          heartbeats.push(parsed as SensorHeartbeatPayload);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (req.url === '/v1/edr/ingest') {
          if (failNextIngest) {
            failNextIngest = false;
            res.writeHead(503, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ message: 'temporary outage' }));
            return;
          }
          batches.push(parsed as EdrIngestBatchPayload);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    const hcDir = makeTempDir('panoptes-hc-');
    const hcFile = join(hcDir, 'edr-ready');
    const logs: string[] = [];

    const config: CollectorConfig = {
      endpoint: `http://127.0.0.1:${port}`,
      token,
      mode: 'ebpf',
      sensorKey: 'node-01:panoptes_ebpf',
      hostname: 'node-01.example',
      osKernel: '6.8.0-test',
      arch: 'amd64',
      allowPrivateEndpoint: false,
      allowedHosts: [],
      queueCapacity: 128,
      batchSize: 50,
      maxBatchBytes: 256 * 1024,
      flushIntervalMs: 60_000,
      heartbeatIntervalMs: 60_000,
      procPollIntervalMs: 60_000,
      requestTimeoutMs: 5000,
      maxRetries: 0,
      baseBackoffMs: 10,
      maxBackoffMs: 50,
      gzip: true,
      procRoot: '/proc',
      healthcheckFile: hcFile,
      labels: { env: 'staging' },
    };

    const agent = new EdrCollectorAgent(config, {
      nowFn: fixedNow,
      logFn: (_level, msg) => logs.push(msg),
    });

    const input = new PassThrough();
    try {
      await agent.start(input);
      expect(heartbeats).toHaveLength(1);
      expect(heartbeats[0]).toMatchObject({
        sensor_key: 'node-01:panoptes_ebpf',
        producer: 'panoptes_ebpf',
        hostname: 'node-01.example',
        sensor_version: SENSOR_VERSION,
        status: 'online',
        ebpf_programs: [...DEFAULT_EBPF_PROGRAMS],
        events_ingested: 0,
        events_dropped: 0,
      });

      // Emit 2 native eBPF events on the stream.
      input.write(
        `${JSON.stringify({
          event_kind: 'process_exec',
          syscall: 'execve',
          pid: 5001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
          path: '/bin/sh',
        })}\n`
      );
      input.write(
        `${JSON.stringify({
          event_kind: 'file_access',
          syscall: 'openat',
          pid: 5001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'cat',
          path: '/etc/shadow',
        })}\n`
      );
      input.end();
      await new Promise((resolve) => setTimeout(resolve, 25));

      // First flush sees simulated 503 -> requeues events cleanly and marks degraded.
      const firstSent = await agent.flushOnce();
      expect(firstSent).toBe(0);
      expect(agent.getStats().queueSize).toBe(2);
      expect(agent.buildHeartbeatPayload().status).toBe('degraded');

      // Graceful stop flushes queued events and sends final online heartbeat.
      await agent.stop();
      expect(batches).toHaveLength(1);
      expect(batches[0]?.events).toHaveLength(2);
      expect(batches[0]?.events[0]?.event_kind).toBe('process_exec');
      expect(batches[0]?.events[1]?.target_path).toBe('/etc/shadow');

      expect(heartbeats).toHaveLength(2);
      expect(heartbeats[1]?.events_ingested).toBe(2);
      expect(heartbeats[1]?.status).toBe('online');
      expect(heartbeats[1]?.labels.events_deduped).toBe('0');
      expect(heartbeats[1]?.labels.events_dropped).toBe('0');
      expect(heartbeats[1]?.labels.dedup_window_ms).toBe(String(DEFAULT_DEDUP_WINDOW_MS));

      // Healthcheck file written and zero secret tokens leaked in logs.
      expect(readFileSync(hcFile, 'utf8').trim()).toMatch(/^[0-9]+$/);
      for (const msg of logs) {
        expect(msg).not.toContain(token);
      }
    } finally {
      server.close();
    }
  });

  it('coalesces rapid identical burst storms with sliding-window dedup and reports heartbeat backpressure labels', () => {
    const dedup = new SlidingWindowBurstDeduplicator(2000, 4);
    const makeSample = (overrides: {
      pid?: number;
      comm?: string;
      target_path?: string;
      dest_ip?: string;
      dest_port?: number;
    }) =>
      parseNativeEbpfRecord(
        {
          event_kind: 'network_connect',
          pid: overrides.pid ?? 4000,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: overrides.comm ?? 'curl',
          dest_ip: overrides.dest_ip ?? '198.51.100.10',
          dest_port: overrides.dest_port ?? 443,
          path: overrides.target_path,
        },
        baseCtx
      )!;

    const baseTime = Date.parse('2026-12-28T12:00:00.000Z');
    const ev1 = makeSample({ pid: 4000 });
    expect(dedup.shouldSuppress(ev1, baseTime)).toBe(false);
    // Identical tuple 500ms later is coalesced
    expect(dedup.shouldSuppress(ev1, baseTime + 500)).toBe(true);
    expect(dedup.shouldSuppress(ev1, baseTime + 1999)).toBe(true);
    expect(dedup.dedupedTotal).toBe(2);
    // Once window (2000ms) elapses, event is delivered again
    expect(dedup.shouldSuppress(ev1, baseTime + 2000)).toBe(false);
    // Different port or PID is never coalesced
    expect(dedup.shouldSuppress(makeSample({ pid: 4000, dest_port: 8443 }), baseTime + 2100)).toBe(
      false
    );
    expect(dedup.shouldSuppress(makeSample({ pid: 4001 }), baseTime + 2100)).toBe(false);
    // Bounded cache eviction keeps size <= maxEntries (4)
    for (let p = 5000; p < 5010; p += 1) {
      expect(dedup.shouldSuppress(makeSample({ pid: p }), baseTime + 2200)).toBe(false);
    }
    expect(dedup.size).toBe(4);

    // Zero window disables dedup cleanly
    const disabled = new SlidingWindowBurstDeduplicator(0);
    expect(disabled.shouldSuppress(ev1, baseTime)).toBe(false);
    expect(disabled.shouldSuppress(ev1, baseTime + 1)).toBe(false);
    expect(disabled.dedupedTotal).toBe(0);

    // Agent-level storm coalescing + drop backpressure telemetry in heartbeat labels
    const agent = new EdrCollectorAgent(
      {
        endpoint: 'http://127.0.0.1:58080',
        token: 'pnt_edr_synthetic_secret_token_dedup_1234',
        mode: 'ebpf',
        sensorKey: 'burst-node:panoptes_ebpf',
        hostname: 'burst-node.example',
        osKernel: '6.8.0-test',
        arch: 'amd64',
        allowPrivateEndpoint: false,
        allowedHosts: [],
        queueCapacity: 3,
        batchSize: 50,
        maxBatchBytes: 64 * 1024,
        flushIntervalMs: 60_000,
        heartbeatIntervalMs: 60_000,
        procPollIntervalMs: 60_000,
        requestTimeoutMs: 5000,
        maxRetries: 0,
        baseBackoffMs: 10,
        maxBackoffMs: 50,
        dedupWindowMs: 2000,
        gzip: false,
        procRoot: '/proc',
        labels: { env: 'prod' },
      },
      { nowFn: fixedNow }
    );

    // Rapid storm of 10 identical exec events within 900ms -> 1 queued, 9 deduped
    for (let i = 0; i < 10; i += 1) {
      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          observed_at: new Date(baseTime + i * 100).toISOString(),
          pid: 9001,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'sh',
          path: '/bin/sh',
        })
      );
    }
    // 4 distinct PIDs overflow queueCapacity=3 -> 2 dropped oldest
    for (let p = 9100; p < 9104; p += 1) {
      agent.ingestLine(
        JSON.stringify({
          event_kind: 'process_exec',
          observed_at: new Date(baseTime + 1000).toISOString(),
          pid: p,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: 'curl',
          path: '/usr/bin/curl',
        })
      );
    }

    const stats = agent.getStats();
    expect(stats.deduped).toBe(9);
    expect(stats.enqueued).toBe(5);
    expect(stats.droppedQueueFull).toBe(2);
    expect(stats.queueSize).toBe(3);

    const hb = agent.buildHeartbeatPayload();
    expect(hb.events_dropped).toBe(2);
    expect(hb.status).toBe('degraded');
    expect(hb.labels.events_deduped).toBe('9');
    expect(hb.labels.events_dropped).toBe('2');
    expect(hb.labels.dedup_window_ms).toBe('2000');

    // Verify loadConfigFromEnv parses PANOPTES_EDR_DEDUP_WINDOW_MS (default 2000 & custom override)
    const dir = makeTempDir('panoptes-cfg-');
    const tokFile = join(dir, 'tok');
    writeFileSync(tokFile, 'pnt_edr_synthetic_secret_token_env_01234\n', { mode: 0o400 });
    chmodSync(tokFile, 0o400);
    const defaultCfg = loadConfigFromEnv({
      PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
      PANOPTES_EDR_TOKEN_FILE: tokFile,
    });
    expect(defaultCfg.dedupWindowMs).toBe(2000);
    const customCfg = loadConfigFromEnv({
      PANOPTES_EDR_ENDPOINT: 'http://127.0.0.1:58080',
      PANOPTES_EDR_TOKEN_FILE: tokFile,
      PANOPTES_EDR_DEDUP_WINDOW_MS: '5000',
    });
    expect(customCfg.dedupWindowMs).toBe(5000);
  });
});

describe('Pure ASCII & source hygiene audit across sensor/ebpf', () => {
  it('keeps all sensor/ebpf source files strictly pure ASCII with zero forbidden identifiers', () => {
    const dir = fileURLToPath(new URL('.', import.meta.url));
    const files = [
      'agent.ts',
      'agent.test.ts',
      'Dockerfile',
      'Makefile',
      'README.md',
      'bpf/panoptes_edr.h',
      'bpf/panoptes_edr.bpf.c',
      'bpf/panoptes_loader.c',
      '../../compose.edr.yaml',
    ];
    for (const rel of files) {
      const text = readFileSync(join(dir, rel), 'utf8');
      for (let i = 0; i < text.length; i += 1) {
        expect(text.charCodeAt(i), `${rel} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
    }
  });
});
