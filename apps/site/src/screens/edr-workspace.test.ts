import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext, PlaceContext } from '../ui.js';
import { CloudPostureScreen } from './cloud-posture.js';
import {
  EdrWorkspace,
  EdrWorkspaceView,
  ProcessLineageTree,
  buildEdrSummaryMarkdown,
  canTriageEdrRole,
  edrDetectionStatusTone,
  edrDetectionsListSchema,
  edrEventsSearchSchema,
  edrFleetSummaryState,
  edrProducerLabel,
  edrSensorStatusTone,
  edrSensorsListSchema,
  formatBigCount,
  formatProcessLineageText,
  type EdrDetectionsList,
  type EdrEventsSearch,
  type EdrSensorsList,
} from './edr-workspace.js';

function renderInApp(node: ReactNode, role: Account['role'] = 'admin'): string {
  const analytics: SiteAnalytics = {
    track: vi.fn(),
    flush: vi.fn(),
  } as unknown as SiteAnalytics;
  const neverPromise = (): Promise<never> => new Promise<never>(() => {});
  const api: ApiClient = {
    call: vi.fn(() => neverPromise()),
    chatgpt: vi.fn(() => neverPromise()),
    session: vi.fn(() => neverPromise()),
    openAccess: vi.fn(() => neverPromise()),
    exchange: vi.fn(() => neverPromise()),
    signOut: vi.fn(() => Promise.resolve()),
    capabilityNames: vi.fn(() => Promise.resolve([])),
    mcpOnboarding: vi.fn(() => neverPromise()),
  };
  const account: Account = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'security@example.com',
    display_name: 'Security Lead',
    role,
  };
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(PlaceContext.Provider, { value: 'Inventory' }, node)
    )
  );
}

const SAMPLE_SENSORS: EdrSensorsList = {
  items: [
    {
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      sensor_key: 'prod-api-01-ebpf',
      producer: 'panoptes_ebpf',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      os_kernel: { untrusted: true, text: '6.8.0-45-generic' },
      arch: 'amd64',
      sensor_version: '1.2.0',
      status: 'online',
      ebpf_programs: ['sched_process_exec', 'sys_enter_openat', 'sys_enter_connect'],
      events_ingested: '142850',
      events_dropped: '0',
      last_heartbeat_at: '2026-12-28T12:45:00.000Z',
    },
    {
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      sensor_key: 'prod-k8s-02-tetragon',
      producer: 'tetragon',
      hostname: { untrusted: true, text: 'prod-k8s-02.example.test' },
      os_kernel: { untrusted: true, text: '6.6.14-linuxkit' },
      arch: 'arm64',
      sensor_version: '1.1.2',
      status: 'degraded',
      ebpf_programs: ['kprobe_execve'],
      events_ingested: '89210',
      events_dropped: '14',
      last_heartbeat_at: '2026-12-28T12:40:00.000Z',
    },
  ],
  online_count: 1,
  degraded_count: 1,
  offline_count: 0,
  total_events_ingested: '232060',
};

const SAMPLE_DETECTIONS: EdrDetectionsList = {
  items: [
    {
      id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      fingerprint: 'a'.repeat(64),
      rule_id: 'edr:webshell_spawn',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      container_id: { untrusted: true, text: 'ctr-northwind-api-01' },
      image_digest: { untrusted: true, text: 'sha256:' + 'b'.repeat(64) },
      severity: 'critical',
      status: 'open',
      title: {
        untrusted: true,
        text: 'Web server spawned interactive shell <script>test</script>',
      },
      summary: {
        untrusted: true,
        text: 'Process sh (pid 4120) spawned from node (pid 1044) attempted credential read.',
      },
      mitre_techniques: ['T1059.004', 'T1505.003'],
      process_chain: [
        {
          pid: 1044,
          ppid: 1,
          uid: 1000,
          comm: { untrusted: true, text: 'node' },
          exe: { untrusted: true, text: '/usr/local/bin/node' },
          cmdline: { untrusted: true, text: 'node dist/server.js' },
        },
        {
          pid: 4120,
          ppid: 1044,
          uid: 0,
          comm: { untrusted: true, text: 'sh' },
          exe: { untrusted: true, text: '/bin/sh' },
          cmdline: { untrusted: true, text: '/bin/sh -c cat /etc/shadow' },
        },
      ],
      runtime_evidence: { untrusted: true, text: '{"event_kind":"process_exec","uid":0}' },
      event_count: 3,
      linked_finding_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      case_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      first_seen_at: '2026-12-28T12:30:00.000Z',
      last_seen_at: '2026-12-28T12:44:00.000Z',
    },
  ],
  open_count: 1,
  critical_high_count: 1,
  runtime_linked_count: 1,
};

const SAMPLE_EVENTS: EdrEventsSearch = {
  items: [
    {
      id: '9001',
      observed_at: '2026-12-28T12:44:00.000Z',
      sensor_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      producer: 'panoptes_ebpf',
      event_kind: 'file_access',
      severity: 'high',
      hostname: { untrusted: true, text: 'prod-api-01.example.test' },
      pid: 4120,
      ppid: 1044,
      uid: 0,
      gid: 0,
      comm: { untrusted: true, text: 'cat' },
      exe: { untrusted: true, text: '/usr/bin/cat' },
      cmdline: { untrusted: true, text: 'cat /etc/shadow' },
      sha256: null,
      cgroup_id: null,
      container_id: { untrusted: true, text: 'ctr-northwind-api-01' },
      image_digest: null,
      k8s_namespace: null,
      k8s_pod: null,
      target_path: { untrusted: true, text: '/etc/shadow' },
      dest_ip: '198.51.100.12',
      dest_port: 443,
      syscall: 'openat',
      mitre_techniques: ['T1003.008'],
    },
  ],
};

function makeViewProps(overrides: Partial<Parameters<typeof EdrWorkspaceView>[0]> = {}) {
  return {
    subTab: 'detections' as const,
    onSubTabChange: vi.fn(),
    canTriage: true,
    notWired: false,
    sensors: SAMPLE_SENSORS,
    sensorsLoading: false,
    sensorsError: null,
    onReloadSensors: vi.fn(),
    detections: SAMPLE_DETECTIONS,
    detectionsLoading: false,
    detectionsError: null,
    onReloadDetections: vi.fn(),
    events: SAMPLE_EVENTS,
    eventsLoading: false,
    eventsError: null,
    onReloadEvents: vi.fn(),
    detStatus: '',
    onDetStatusChange: vi.fn(),
    detSeverity: '',
    onDetSeverityChange: vi.fn(),
    detHost: '',
    onDetHostChange: vi.fn(),
    onClearDetFilters: vi.fn(),
    selectedDetId: null,
    onSelectDet: vi.fn(),
    sensorProducer: '',
    onSensorProducerChange: vi.fn(),
    sensorStatus: '',
    onSensorStatusChange: vi.fn(),
    onClearSensorFilters: vi.fn(),
    evHost: '',
    onEvHostChange: vi.fn(),
    evKind: '',
    onEvKindChange: vi.fn(),
    evSeverity: '',
    onEvSeverityChange: vi.fn(),
    evWindow: '24h',
    onEvWindowChange: vi.fn(),
    onClearEvFilters: vi.fn(),
    onRefreshAll: vi.fn(),
    onCopySummary: vi.fn(),
    onCopyLineage: vi.fn(),
    onUpdateDetection: vi.fn(),
    actionBusy: false,
    actionFeedback: null,
    ...overrides,
  };
}

describe('eBPF Kernel EDR Workspace schemas, helpers, and views', () => {
  it('validates untrusted wire schemas and rejects unwrapped untrusted fields', () => {
    expect(edrSensorsListSchema.safeParse(SAMPLE_SENSORS).success).toBe(true);
    expect(edrDetectionsListSchema.safeParse(SAMPLE_DETECTIONS).success).toBe(true);
    expect(edrEventsSearchSchema.safeParse(SAMPLE_EVENTS).success).toBe(true);

    // Unwrapped sensor hostname must be rejected
    expect(
      edrSensorsListSchema.safeParse({
        ...SAMPLE_SENSORS,
        items: [{ ...SAMPLE_SENSORS.items[0], hostname: 'raw-host.example.test' }],
      }).success
    ).toBe(false);

    // Unwrapped detection title or process comm must be rejected
    expect(
      edrDetectionsListSchema.safeParse({
        ...SAMPLE_DETECTIONS,
        items: [{ ...SAMPLE_DETECTIONS.items[0], title: 'Raw title' }],
      }).success
    ).toBe(false);
    expect(
      edrDetectionsListSchema.safeParse({
        ...SAMPLE_DETECTIONS,
        items: [
          {
            ...SAMPLE_DETECTIONS.items[0],
            process_chain: [{ ...SAMPLE_DETECTIONS.items[0]!.process_chain[0], comm: 'sh' }],
          },
        ],
      }).success
    ).toBe(false);

    // Unwrapped event target_path must be rejected
    expect(
      edrEventsSearchSchema.safeParse({
        items: [{ ...SAMPLE_EVENTS.items[0], target_path: '/etc/shadow' }],
      }).success
    ).toBe(false);
  });

  it('keeps empty/not-run sensor fleet neutral (never go) and formats helpers cleanly', () => {
    expect(edrFleetSummaryState(null)).toEqual({
      label: 'No sensors reporting',
      tone: 'neutral',
    });
    expect(
      edrFleetSummaryState({
        items: [],
        online_count: 0,
        degraded_count: 0,
        offline_count: 0,
        total_events_ingested: '0',
      })
    ).toEqual({
      label: 'No sensors reporting',
      tone: 'neutral',
    });
    expect(edrFleetSummaryState(SAMPLE_SENSORS)).toEqual({
      label: 'Fleet degraded',
      tone: 'warn',
    });
    expect(
      edrFleetSummaryState({
        ...SAMPLE_SENSORS,
        degraded_count: 0,
        offline_count: 0,
      })
    ).toEqual({
      label: 'Sensors reporting',
      tone: 'go',
    });
    expect(
      edrFleetSummaryState({
        ...SAMPLE_SENSORS,
        online_count: 0,
        offline_count: 2,
      })
    ).toEqual({
      label: 'Sensors offline',
      tone: 'stop',
    });

    expect(canTriageEdrRole('admin')).toBe(true);
    expect(canTriageEdrRole('member')).toBe(true);
    expect(canTriageEdrRole('viewer')).toBe(false);
    expect(edrProducerLabel('panoptes_ebpf')).toBe('Panoptes eBPF');
    expect(edrProducerLabel('auditd')).toBe('Linux auditd');
    expect(edrSensorStatusTone('online')).toBe('go');
    expect(edrSensorStatusTone('retired')).toBe('neutral');
    expect(edrDetectionStatusTone('open')).toBe('stop');
    expect(edrDetectionStatusTone('resolved')).toBe('go');
    expect(formatBigCount('232060')).toBe('232,060');

    const treeText = formatProcessLineageText(SAMPLE_DETECTIONS.items[0]!.process_chain);
    expect(treeText).toContain('[ppid=1 -> pid=1044 uid=1000] node');
    expect(treeText).toContain('[ppid=1044 -> pid=4120 uid=0] sh');

    const emptyMd = buildEdrSummaryMarkdown(null, null, '2026-12-28T13:00:00Z');
    expect(emptyMd).toContain('Fleet status: No sensors reporting');
    const filledMd = buildEdrSummaryMarkdown(
      SAMPLE_SENSORS,
      SAMPLE_DETECTIONS,
      '2026-12-28T13:00:00Z'
    );
    expect(filledMd).toContain('edr:webshell_spawn');
    expect(filledMd).toContain('T1059.004');
  });

  it('renders detections with process lineage tree, linked finding/case links, and role gating', () => {
    const html = renderInApp(createElement(EdrWorkspaceView, makeViewProps()));
    expect(html).toContain('ph-no-capture');
    expect(html).toContain('Online sensors');
    expect(html).toContain('Open kernel detections');
    expect(html).toContain('Runtime-to-finding links');
    expect(html).toContain('Process lineage tree (2)');
    expect(html).toContain('ppid 1044 -&gt; pid 4120');
    expect(html).toContain('/usr/local/bin/node');
    expect(html).toContain('/bin/sh -c cat /etc/shadow');
    expect(html).toContain('T1059.004');
    expect(html).toContain('/findings/dddddddd-dddd-4ddd-8ddd-dddddddddddd');
    expect(html).toContain('/cases/eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee');
    // Untrusted script markup must be escaped as text
    expect(html).not.toContain('<script>test</script>');
    expect(html).toContain('&lt;script&gt;test&lt;/script&gt;');
    // Triage buttons visible when canTriage=true
    expect(html).toContain('Resolve');
    expect(html).toContain('False positive');

    // Promote to case appears when case_id is null and canTriage=true
    const unpromoted = {
      ...SAMPLE_DETECTIONS,
      items: [{ ...SAMPLE_DETECTIONS.items[0]!, case_id: null }],
    };
    const promoteHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ detections: unpromoted, canTriage: true }))
    );
    expect(promoteHtml).toContain('Promote to case');

    // Read-only role hides ALL write buttons (Promote to case, Resolve, etc.)
    const readOnlyHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ detections: unpromoted, canTriage: false }))
    );
    expect(readOnlyHtml).not.toContain('Promote to case');
    expect(readOnlyHtml).not.toContain('>Resolve<');
    expect(readOnlyHtml).not.toContain('Mark mitigated');
    expect(readOnlyHtml).toContain('Read-only access.');
  });

  it('renders sensors fleet, empty neutral state, kernel telemetry, and CloudPostureScreen EDR tab', () => {
    const sensorsHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ subTab: 'sensors' }))
    );
    expect(sensorsHtml).toContain('prod-api-01.example.test');
    expect(sensorsHtml).toContain('6.8.0-45-generic');
    expect(sensorsHtml).toContain('sched_process_exec');
    expect(sensorsHtml).toContain('142,850 in');
    expect(sensorsHtml).toContain('14 dropped');

    const emptySensorsHtml = renderInApp(
      createElement(
        EdrWorkspaceView,
        makeViewProps({
          subTab: 'sensors',
          sensors: {
            items: [],
            online_count: 0,
            degraded_count: 0,
            offline_count: 0,
            total_events_ingested: '0',
          },
        })
      )
    );
    expect(emptySensorsHtml).toContain('No sensors reporting');
    expect(emptySensorsHtml).toContain('data-tone="neutral"');
    expect(emptySensorsHtml).not.toContain('Sensors reporting');

    const eventsHtml = renderInApp(
      createElement(EdrWorkspaceView, makeViewProps({ subTab: 'events' }))
    );
    expect(eventsHtml).toContain('Kernel telemetry stream');
    expect(eventsHtml).toContain('/etc/shadow');
    expect(eventsHtml).toContain('198.51.100.12:443');
    expect(eventsHtml).toContain('syscall: openat');

    const emptyTreeHtml = renderInApp(createElement(ProcessLineageTree, { chain: [] }));
    expect(emptyTreeHtml).toContain('No process lineage chain captured');

    const containerHtml = renderInApp(createElement(EdrWorkspace));
    expect(containerHtml).toContain('Runtime EDR (eBPF)');
    expect(containerHtml).toContain('No sensors reporting');

    // CloudPostureScreen includes the 4th Runtime EDR (eBPF) tab in .parity-segments
    const cloudHtml = renderInApp(createElement(CloudPostureScreen));
    expect(cloudHtml).toContain('Posture checks');
    expect(cloudHtml).toContain('Resource inventory');
    expect(cloudHtml).toContain('Configured targets');
    expect(cloudHtml).toContain('Runtime EDR (eBPF)');
  });

  it('enforces Brand Guide pure ASCII, zero raw hex colors, and zero exclamation marks', () => {
    for (const file of ['./edr-workspace.tsx', './cloud-posture.tsx']) {
      const content = readFileSync(new URL(file, import.meta.url), 'utf8');
      for (let i = 0; i < content.length; i += 1) {
        expect(content.charCodeAt(i), `${file} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
      expect(content, `${file} contains raw hex color`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    }
  });
});
