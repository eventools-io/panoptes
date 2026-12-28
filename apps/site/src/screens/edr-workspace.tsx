// eBPF Kernel EDR workspace mounted inside /cloud-posture ('edr' tab).
// Displays read-only eBPF / Tetragon / Falco / auditd / osquery sensor fleet health,
// runtime kernel detections with visual process lineage trees, runtime-to-finding links,
// role-gated triage/case-promotion actions, and partition-pruned kernel telemetry search.
import {
  ArrowClockwise,
  ArrowSquareOut,
  Copy,
  Cpu,
  GitBranch,
  Pulse,
  ShieldWarning,
} from '@phosphor-icons/react';
import type {
  EdrDetectionStatus,
  EdrEventKind,
  EdrProducer,
  EdrSensorArch,
  EdrSensorStatus,
} from '@panoptes/core/edr';
import { type ReactNode, useId, useMemo, useRef, useState } from 'react';
import { z } from 'zod';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, prettyJson } from '../format.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import {
  KpiStrip,
  StatusPill,
  type Tone,
  copyTextSafely,
  onSelectableRowKeyDown,
} from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';
import { outside, useAction } from './workflow-ui.js';

export const EDR_PRODUCERS = [
  'panoptes_ebpf',
  'tetragon',
  'falco',
  'auditd',
  'osquery',
] as const satisfies readonly EdrProducer[];

export const EDR_SENSOR_STATUSES = [
  'online',
  'degraded',
  'offline',
  'retired',
] as const satisfies readonly EdrSensorStatus[];

export const EDR_SENSOR_ARCHS = [
  'amd64',
  'arm64',
  'x86_64',
  'aarch64',
  'unknown',
] as const satisfies readonly EdrSensorArch[];

export const EDR_DETECTION_STATUSES = [
  'open',
  'investigating',
  'mitigated',
  'resolved',
  'false_positive',
] as const satisfies readonly EdrDetectionStatus[];

export const EDR_EVENT_KINDS = [
  'process_exec',
  'file_access',
  'network_connect',
  'ptrace',
  'namespace_escape',
  'mount_op',
  'memfd_exec',
  'kernel_module',
  'privilege_change',
  'container_drift',
] as const satisfies readonly EdrEventKind[];

export const EDR_TELEMETRY_WINDOWS = [
  { key: '1h', label: 'Last 1 hour', hours: 1 },
  { key: '6h', label: 'Last 6 hours', hours: 6 },
  { key: '24h', label: 'Last 24 hours', hours: 24 },
  { key: '72h', label: 'Last 72 hours', hours: 72 },
  { key: '7d', label: 'Last 7 days', hours: 168 },
] as const;

export type EdrSubTab = 'detections' | 'sensors' | 'events';

// ---------------------------------------------------------------------------
// Wire schemas synchronized with packages/capabilities/src/edr.ts
// ---------------------------------------------------------------------------

export const edrSensorViewSchema = z.object({
  id: z.string(),
  sensor_key: z.string(),
  producer: z.enum(EDR_PRODUCERS),
  hostname: outside,
  os_kernel: outside.nullable(),
  arch: z.enum(EDR_SENSOR_ARCHS).nullable(),
  sensor_version: z.string(),
  status: z.enum(EDR_SENSOR_STATUSES),
  ebpf_programs: z.array(z.string()),
  events_ingested: z.string(),
  events_dropped: z.string(),
  labels: outside.optional(),
  last_heartbeat_at: z.string(),
  created_at: z.string().optional(),
  updated_at: z.string().optional(),
});
export type EdrSensorView = z.output<typeof edrSensorViewSchema>;

export const edrSensorsListSchema = z.object({
  items: z.array(edrSensorViewSchema),
  online_count: z.int(),
  degraded_count: z.int(),
  offline_count: z.int(),
  total_events_ingested: z.string(),
});
export type EdrSensorsList = z.output<typeof edrSensorsListSchema>;

export const edrProcessChainNodeSchema = z.object({
  pid: z.int(),
  ppid: z.int(),
  uid: z.int(),
  comm: outside,
  exe: outside.nullable(),
  cmdline: outside.nullable(),
});
export type EdrProcessChainNode = z.output<typeof edrProcessChainNodeSchema>;

export const edrDetectionViewSchema = z.object({
  id: z.string(),
  fingerprint: z.string(),
  rule_id: z.string(),
  sensor_id: z.string().nullable(),
  hostname: outside,
  container_id: outside.nullable(),
  image_digest: outside.nullable(),
  severity: z.enum(SEVERITIES),
  status: z.enum(EDR_DETECTION_STATUSES),
  title: outside,
  summary: outside,
  mitre_techniques: z.array(z.string()),
  process_chain: z.array(edrProcessChainNodeSchema),
  runtime_evidence: outside,
  event_count: z.int(),
  linked_finding_id: z.string().nullable(),
  case_id: z.string().nullable(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});
export type EdrDetectionView = z.output<typeof edrDetectionViewSchema>;

export const edrDetectionsListSchema = z.object({
  items: z.array(edrDetectionViewSchema),
  open_count: z.int(),
  critical_high_count: z.int(),
  runtime_linked_count: z.int(),
});
export type EdrDetectionsList = z.output<typeof edrDetectionsListSchema>;

export const edrDetectionUpdateResultSchema = z.object({
  id: z.string(),
  status: z.enum(EDR_DETECTION_STATUSES),
  case_id: z.string().nullable(),
});
export type EdrDetectionUpdateResult = z.output<typeof edrDetectionUpdateResultSchema>;

export const edrEventViewSchema = z.object({
  id: z.string(),
  observed_at: z.string(),
  received_at: z.string().optional(),
  sensor_id: z.string().nullable(),
  producer: z.enum(EDR_PRODUCERS),
  event_kind: z.enum(EDR_EVENT_KINDS),
  severity: z.enum(SEVERITIES),
  hostname: outside,
  pid: z.int(),
  ppid: z.int(),
  uid: z.int(),
  gid: z.int().optional().default(0),
  comm: outside,
  exe: outside.nullable(),
  cmdline: outside.nullable(),
  sha256: z.string().nullable().optional().default(null),
  cgroup_id: outside.nullable().optional().default(null),
  container_id: outside.nullable().optional().default(null),
  image_digest: outside.nullable().optional().default(null),
  k8s_namespace: outside.nullable().optional().default(null),
  k8s_pod: outside.nullable().optional().default(null),
  target_path: outside.nullable(),
  dest_ip: z.string().nullable(),
  dest_port: z.int().nullable(),
  syscall: z.string().nullable(),
  mitre_techniques: z.array(z.string()).default([]),
  attrs: outside.optional(),
  raw_digest: z.string().optional(),
});
export type EdrEventView = z.output<typeof edrEventViewSchema>;

export const edrEventsSearchSchema = z.object({
  items: z.array(edrEventViewSchema),
});
export type EdrEventsSearch = z.output<typeof edrEventsSearchSchema>;

// ---------------------------------------------------------------------------
// Pure presentation, formatting, and RBAC helpers
// ---------------------------------------------------------------------------

/** Triage-capable roles (admin or member). Read-only viewers never see mutation controls. */
export function canTriageEdrRole(role: string): boolean {
  return role === 'admin' || role === 'member';
}

export function edrProducerLabel(producer: EdrProducer): string {
  switch (producer) {
    case 'panoptes_ebpf':
      return 'Panoptes eBPF';
    case 'tetragon':
      return 'Tetragon';
    case 'falco':
      return 'Falco';
    case 'auditd':
      return 'Linux auditd';
    case 'osquery':
      return 'osquery';
  }
}

export function edrSensorStatusTone(status: EdrSensorStatus): Tone {
  switch (status) {
    case 'online':
      return 'go';
    case 'degraded':
      return 'warn';
    case 'offline':
      return 'stop';
    case 'retired':
      return 'neutral';
  }
}

export function edrDetectionStatusTone(status: EdrDetectionStatus): Tone {
  switch (status) {
    case 'open':
      return 'stop';
    case 'investigating':
      return 'warn';
    case 'mitigated':
      return 'signal';
    case 'resolved':
      return 'go';
    case 'false_positive':
      return 'neutral';
  }
}

export function edrFleetSummaryState(sensors: EdrSensorsList | null): {
  label: string;
  tone: Tone;
} {
  if (!sensors || sensors.items.length === 0) {
    return { label: 'No sensors reporting', tone: 'neutral' };
  }
  if (sensors.online_count === 0) {
    return { label: 'Sensors offline', tone: 'stop' };
  }
  if (sensors.degraded_count > 0 || sensors.offline_count > 0) {
    return { label: 'Fleet degraded', tone: 'warn' };
  }
  return { label: 'Sensors reporting', tone: 'go' };
}

/** Formats decimal integer strings (from PostgreSQL bigint) cleanly with commas. */
export function formatBigCount(decimalText: string): string {
  const cleaned = decimalText.trim();
  if (!/^[0-9]+$/.test(cleaned)) return cleaned || '0';
  return cleaned.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function hasNonZeroCount(decimalText: string): boolean {
  return /^[0-9]+$/.test(decimalText.trim()) && /[1-9]/.test(decimalText);
}

/** Builds a plain-ASCII copyable text tree for a detection's process lineage chain. */
export function formatProcessLineageText(chain: readonly EdrProcessChainNode[]): string {
  if (chain.length === 0) return 'No process lineage recorded.';
  return chain
    .map((node, index) => {
      const prefix = index === 0 ? '' : '  '.repeat(index) + '-> ';
      const exe = node.exe ? ` exe=${node.exe.text}` : '';
      const cmd = node.cmdline ? ` cmd=${node.cmdline.text}` : '';
      return `${prefix}[ppid=${node.ppid} -> pid=${node.pid} uid=${node.uid}] ${node.comm.text}${exe}${cmd}`;
    })
    .join('\n');
}

/** Builds a clean ASCII Markdown summary of eBPF EDR fleet health and open runtime detections. */
export function buildEdrSummaryMarkdown(
  sensors: EdrSensorsList | null,
  detections: EdrDetectionsList | null,
  generatedAtIso = new Date().toISOString()
): string {
  const fleet = edrFleetSummaryState(sensors);
  const lines: string[] = [
    '# Panoptes Runtime EDR (eBPF) Summary',
    '',
    `- Generated (UTC): ${generatedAtIso}`,
    `- Fleet status: ${fleet.label}`,
    `- Sensors: ${sensors ? `${sensors.online_count} online, ${sensors.degraded_count} degraded, ${sensors.offline_count} offline (${sensors.items.length} total)` : 'Not run'}`,
    `- Kernel events ingested: ${sensors ? formatBigCount(sensors.total_events_ingested) : '0'}`,
    `- Open detections: ${detections ? `${detections.open_count} open (${detections.critical_high_count} critical/high, ${detections.runtime_linked_count} linked to findings)` : 'Not run'}`,
    '',
  ];

  const items = detections?.items ?? [];
  if (items.length > 0) {
    lines.push('## Runtime Detections', '');
    for (const det of items.slice(0, 15)) {
      const mitre = det.mitre_techniques.length > 0 ? ` [${det.mitre_techniques.join(', ')}]` : '';
      lines.push(
        `- **[${label(det.severity)}]** \`${det.rule_id}\` on \`${det.hostname.text}\` (${label(det.status)})${mitre}: ${det.title.text}`
      );
    }
    if (items.length > 15) {
      lines.push(`- ... and ${items.length - 15} additional runtime detections`);
    }
    lines.push('');
  }

  lines.push(
    '> Boundary notice: Strictly defensive read-only eBPF/Tetragon/Falco/auditd telemetry. Empty fleets report No sensors reporting, never a passing health check.',
    ''
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Visual Process Lineage Tree (ppid -> pid -> child)
// ---------------------------------------------------------------------------

export function ProcessLineageTree({
  chain,
  onCopy,
}: {
  chain: readonly EdrProcessChainNode[];
  onCopy?: () => void;
}): ReactNode {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="tag-type inline-flex items-center gap-1.5 text-muted">
          <GitBranch size={14} aria-hidden="true" />
          Process lineage tree ({chain.length})
        </p>
        {onCopy && chain.length > 0 ? (
          <Button onClick={onCopy}>
            <Copy size={14} aria-hidden="true" />
            Copy lineage
          </Button>
        ) : null}
      </div>
      {chain.length === 0 ? (
        <p className="text-xs text-muted">No process lineage chain captured for this detection.</p>
      ) : (
        <ol className="attack-diagram ph-no-capture" aria-label="Process lineage tree">
          {chain.map((node, index) => {
            const role = index === 0 ? 'entry' : index === chain.length - 1 ? 'target' : 'hop';
            return (
              <li key={`${node.ppid}-${node.pid}-${index}`} className="attack-step">
                {index > 0 ? (
                  <div className="attack-via">
                    <span>
                      ppid {node.ppid} -&gt; pid {node.pid}
                    </span>
                  </div>
                ) : null}
                <div className="attack-node" data-role={role}>
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span className="attack-node-kind">
                      Step {index + 1} | PID {node.pid} | PPID {node.ppid} | UID {node.uid}
                    </span>
                    {node.uid === 0 ? <StatusPill tone="warn">root</StatusPill> : null}
                  </div>
                  <span className="attack-node-label">
                    <Text value={node.comm} />
                  </span>
                  {node.exe ? (
                    <span className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                      exe: <Text value={node.exe} />
                    </span>
                  ) : null}
                  {node.cmdline ? (
                    <span className="font-mono text-xs text-ink [overflow-wrap:anywhere]">
                      cmd: <Text value={node.cmdline} />
                    </span>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Pure presentational view (exported for deterministic SSR / Vitest coverage)
// ---------------------------------------------------------------------------

export interface EdrWorkspaceViewProps {
  subTab: EdrSubTab;
  onSubTabChange: (tab: EdrSubTab) => void;
  canTriage: boolean;
  notWired: boolean;
  sensors: EdrSensorsList | null;
  sensorsLoading: boolean;
  sensorsError: string | null;
  onReloadSensors: () => void;
  detections: EdrDetectionsList | null;
  detectionsLoading: boolean;
  detectionsError: string | null;
  onReloadDetections: () => void;
  events: EdrEventsSearch | null;
  eventsLoading: boolean;
  eventsError: string | null;
  onReloadEvents: () => void;
  detStatus: string;
  onDetStatusChange: (v: string) => void;
  detSeverity: string;
  onDetSeverityChange: (v: string) => void;
  detHost: string;
  onDetHostChange: (v: string) => void;
  onClearDetFilters: () => void;
  selectedDetId: string | null;
  onSelectDet: (id: string) => void;
  sensorProducer: string;
  onSensorProducerChange: (v: string) => void;
  sensorStatus: string;
  onSensorStatusChange: (v: string) => void;
  onClearSensorFilters: () => void;
  evHost: string;
  onEvHostChange: (v: string) => void;
  evKind: string;
  onEvKindChange: (v: string) => void;
  evSeverity: string;
  onEvSeverityChange: (v: string) => void;
  evWindow: string;
  onEvWindowChange: (v: string) => void;
  onClearEvFilters: () => void;
  onRefreshAll: () => void;
  onCopySummary: () => void;
  onCopyLineage: (chain: readonly EdrProcessChainNode[]) => void;
  onUpdateDetection: (id: string, status: EdrDetectionStatus, promoteToCase?: boolean) => void;
  actionBusy: boolean;
  actionFeedback: ReactNode;
}

export function EdrWorkspaceView(props: EdrWorkspaceViewProps): ReactNode {
  const { analytics } = useApp();
  const detFilterRef = useRef<HTMLSelectElement>(null);
  const sensorFilterRef = useRef<HTMLSelectElement>(null);
  const evFilterRef = useRef<HTMLInputElement>(null);

  const detStatusId = useId();
  const detSevId = useId();
  const detHostId = useId();
  const sensorProdId = useId();
  const sensorStatId = useId();
  const evHostId = useId();
  const evKindId = useId();
  const evSevId = useId();
  const evWindowId = useId();

  const fleetState = edrFleetSummaryState(props.sensors);
  const sensorItems = props.sensors?.items ?? [];
  const detectionItems = props.detections?.items ?? [];
  const eventItems = props.events?.items ?? [];
  const activeDet =
    detectionItems.find((d) => d.id === props.selectedDetId) ?? detectionItems[0] ?? null;

  const hasDetFilters = !!(props.detStatus || props.detSeverity || props.detHost.trim());
  const hasSensorFilters = !!(props.sensorProducer || props.sensorStatus);
  const hasEvFilters = !!(
    props.evHost.trim() ||
    props.evKind ||
    props.evSeverity ||
    props.evWindow !== '24h'
  );

  const onlineKpiTone: Tone =
    !props.sensors || props.sensors.items.length === 0
      ? 'neutral'
      : props.sensors.online_count === 0
        ? 'stop'
        : props.sensors.degraded_count > 0 || props.sensors.offline_count > 0
          ? 'warn'
          : 'go';

  return (
    <section
      className="parity-page ph-no-capture"
      aria-label="Runtime EDR eBPF workspace"
      data-testid="edr-workspace"
    >
      <div className="v2-callout" data-tone="neutral">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="v2-card-title inline-flex items-center gap-1.5">
              <Cpu size={16} aria-hidden="true" />
              Runtime EDR (eBPF)
            </h2>
            <StatusPill tone={fleetState.tone} dot>
              {fleetState.label}
            </StatusPill>
          </div>
          <span>
            Read-only Linux eBPF CO-RE, Tetragon, Falco, auditd, and osquery telemetry correlated
            with open code and cloud findings. No automated process termination runs from this
            console.
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button
            onClick={props.onRefreshAll}
            busy={props.sensorsLoading || props.detectionsLoading || props.eventsLoading}
          >
            <ArrowClockwise size={16} aria-hidden="true" />
            Refresh EDR
          </Button>
          <Button onClick={props.onCopySummary}>
            <Copy size={16} aria-hidden="true" />
            Copy EDR summary
          </Button>
        </div>
      </div>

      {props.notWired ? (
        <div className="v2-callout" data-tone="warn" role="status">
          <span>
            Runtime EDR capabilities are not enabled on this API instance yet. Fleet status remains{' '}
            <strong>No sensors reporting</strong> until the EDR ingestion backend is wired.
          </span>
          <StatusPill tone="neutral">Not run</StatusPill>
        </div>
      ) : null}

      {props.actionFeedback}

      <KpiStrip
        label="Runtime EDR totals"
        items={[
          {
            term: 'Online sensors',
            value:
              props.sensorsError && !props.notWired
                ? '-'
                : props.sensors
                  ? props.sensors.online_count
                  : 0,
            tone: onlineKpiTone,
          },
          {
            term: 'Open kernel detections',
            value:
              props.detectionsError && !props.notWired
                ? '-'
                : props.detections
                  ? props.detections.open_count
                  : 0,
            tone: (props.detections?.open_count ?? 0) > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'Critical/High runtime alerts',
            value:
              props.detectionsError && !props.notWired
                ? '-'
                : props.detections
                  ? props.detections.critical_high_count
                  : 0,
            tone: (props.detections?.critical_high_count ?? 0) > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'Runtime-to-finding links',
            value:
              props.detectionsError && !props.notWired
                ? '-'
                : props.detections
                  ? props.detections.runtime_linked_count
                  : 0,
            tone: (props.detections?.runtime_linked_count ?? 0) > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Kernel events ingested',
            value:
              props.sensorsError && !props.notWired
                ? '-'
                : formatBigCount(props.sensors?.total_events_ingested ?? '0'),
            tone: 'neutral',
          },
        ]}
      />

      <div className="parity-segments" role="group" aria-label="Runtime EDR sections">
        <button
          type="button"
          aria-pressed={props.subTab === 'detections'}
          onClick={() => props.onSubTabChange('detections')}
        >
          Runtime detections ({detectionItems.length})
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'sensors'}
          onClick={() => props.onSubTabChange('sensors')}
        >
          Sensors fleet ({sensorItems.length})
        </button>
        <button
          type="button"
          aria-pressed={props.subTab === 'events'}
          onClick={() => props.onSubTabChange('events')}
        >
          Kernel telemetry ({eventItems.length})
        </button>
      </div>

      {props.subTab === 'detections' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="Runtime kernel detections">
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Status" htmlFor={detStatusId}>
                  <select
                    ref={detFilterRef}
                    id={detStatusId}
                    className={INPUT}
                    value={props.detStatus}
                    onChange={(e) => props.onDetStatusChange(e.target.value)}
                  >
                    <option value="">All statuses</option>
                    {EDR_DETECTION_STATUSES.map((st) => (
                      <option key={st} value={st}>
                        {label(st)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Severity" htmlFor={detSevId}>
                  <select
                    id={detSevId}
                    className={INPUT}
                    value={props.detSeverity}
                    onChange={(e) => props.onDetSeverityChange(e.target.value)}
                  >
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field-wide">
                <Field label="Hostname" htmlFor={detHostId}>
                  <input
                    id={detHostId}
                    type="search"
                    className={INPUT + ' ph-no-capture'}
                    placeholder="Filter by host (e.g. prod-api-01)"
                    maxLength={255}
                    value={props.detHost}
                    onChange={(e) => props.onDetHostChange(e.target.value)}
                  />
                </Field>
              </div>
              {hasDetFilters ? (
                <Button
                  onClick={() => {
                    props.onClearDetFilters();
                    detFilterRef.current?.focus();
                  }}
                >
                  Clear filters
                </Button>
              ) : null}
            </div>

            <TableFrame label="Runtime kernel detections">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Detection
                  </th>
                  <th scope="col" className={TH}>
                    Host
                  </th>
                  <th scope="col" className={TH}>
                    Severity
                  </th>
                  <th scope="col" className={TH}>
                    Status
                  </th>
                  <th scope="col" className={TH}>
                    Links
                  </th>
                  <th scope="col" className={TH}>
                    Last seen
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={6}
                  loading={props.detectionsLoading && props.detections === null}
                  error={
                    props.detectionsError && !props.notWired ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <ErrorNotice
                          code={props.detectionsError}
                          surface="page"
                          capability="edr.detections_list"
                          analytics={analytics}
                        />
                        <Button onClick={props.onReloadDetections}>Retry</Button>
                      </div>
                    ) : null
                  }
                  empty={!props.detectionsLoading && detectionItems.length === 0}
                  emptyText={
                    hasDetFilters
                      ? 'No runtime detections match these filters. Clear the filters to inspect all recorded detections.'
                      : 'No runtime kernel detections recorded yet. Deploy an eBPF, Tetragon, Falco, or auditd sensor to stream host telemetry.'
                  }
                />
                {detectionItems.map((det) => (
                  <tr
                    key={det.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={activeDet?.id === det.id}
                    onClick={() => props.onSelectDet(det.id)}
                    onKeyDown={(e) => onSelectableRowKeyDown(e, () => props.onSelectDet(det.id))}
                  >
                    <DataCell label="Detection" className={TD}>
                      <div className="font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={det.title} />
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-xs text-muted">
                        <span className="[overflow-wrap:anywhere]">{det.rule_id}</span>
                        {det.mitre_techniques.slice(0, 3).map((tech) => (
                          <StatusPill key={tech}>{tech}</StatusPill>
                        ))}
                      </div>
                    </DataCell>
                    <DataCell label="Host" className={TD + ' font-mono text-xs'}>
                      <div className="text-ink [overflow-wrap:anywhere]">
                        <Text value={det.hostname} />
                      </div>
                      {det.container_id ? (
                        <div className="text-muted [overflow-wrap:anywhere]">
                          ctr: <Text value={det.container_id} />
                        </div>
                      ) : null}
                    </DataCell>
                    <DataCell label="Severity" className={TD}>
                      <Mark value={det.severity} />
                    </DataCell>
                    <DataCell label="Status" className={TD}>
                      <StatusPill tone={edrDetectionStatusTone(det.status)} dot>
                        {label(det.status)}
                      </StatusPill>
                    </DataCell>
                    <DataCell label="Links" className={TD}>
                      <div className="flex flex-col gap-1 text-xs">
                        {det.linked_finding_id ? (
                          <span onClick={(e) => e.stopPropagation()}>
                            <Link
                              to={'/findings/' + det.linked_finding_id}
                              className="inline-flex items-center gap-1 text-accent hover:underline"
                            >
                              Linked finding
                              <ArrowSquareOut size={12} aria-hidden="true" />
                            </Link>
                          </span>
                        ) : null}
                        {det.case_id ? (
                          <span onClick={(e) => e.stopPropagation()}>
                            <Link
                              to={'/cases/' + det.case_id}
                              className="inline-flex items-center gap-1 text-accent hover:underline"
                            >
                              Linked case
                              <ArrowSquareOut size={12} aria-hidden="true" />
                            </Link>
                          </span>
                        ) : null}
                        {!det.linked_finding_id && !det.case_id ? (
                          <span className="text-muted">None</span>
                        ) : null}
                      </div>
                    </DataCell>
                    <DataCell label="Last seen" className={TD + ' whitespace-nowrap text-xs'}>
                      {formatTime(det.last_seen_at)}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>
          </section>

          <aside className="parity-panel" aria-label="Detection lineage and triage">
            <h3 className="inline-flex items-center gap-2 text-base font-semibold">
              <ShieldWarning size={16} aria-hidden="true" />
              Detection lineage and triage
            </h3>
            {!activeDet ? (
              <p className="text-sm text-muted">
                Select a runtime detection to inspect its process lineage tree, MITRE ATT&amp;CK
                tags, linked findings, and triage actions.
              </p>
            ) : (
              <div className="flex flex-col gap-3 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <Mark value={activeDet.severity} />
                  <StatusPill tone={edrDetectionStatusTone(activeDet.status)} dot>
                    {label(activeDet.status)}
                  </StatusPill>
                  <StatusPill>{activeDet.event_count} events</StatusPill>
                </div>

                <div>
                  <h4 className="text-sm font-semibold text-ink [overflow-wrap:anywhere]">
                    <Text value={activeDet.title} />
                  </h4>
                  <p className="mt-1 font-mono text-xs text-muted [overflow-wrap:anywhere]">
                    {activeDet.rule_id} | Host: <Text value={activeDet.hostname} />
                  </p>
                  <p className="mt-0.5 font-mono text-xs text-muted">
                    First seen {formatTime(activeDet.first_seen_at)} | Last seen{' '}
                    {formatTime(activeDet.last_seen_at)}
                  </p>
                </div>

                <p className="text-sm text-ink [overflow-wrap:anywhere]">
                  <Text value={activeDet.summary} />
                </p>

                {activeDet.mitre_techniques.length > 0 ? (
                  <div
                    className="flex flex-wrap items-center gap-1.5"
                    aria-label="MITRE techniques"
                  >
                    {activeDet.mitre_techniques.map((tech) => (
                      <StatusPill key={tech} tone="signal">
                        {tech}
                      </StatusPill>
                    ))}
                  </div>
                ) : null}

                {activeDet.container_id || activeDet.image_digest ? (
                  <dl className="grid gap-1 rounded-[var(--radius-control)] border border-line bg-page p-2.5 font-mono text-xs">
                    {activeDet.container_id ? (
                      <div className="flex flex-wrap gap-1.5">
                        <dt className="text-muted">Container:</dt>
                        <dd className="text-ink [overflow-wrap:anywhere]">
                          <Text value={activeDet.container_id} />
                        </dd>
                      </div>
                    ) : null}
                    {activeDet.image_digest ? (
                      <div className="flex flex-wrap gap-1.5">
                        <dt className="text-muted">Image digest:</dt>
                        <dd className="text-ink [overflow-wrap:anywhere]">
                          <Text value={activeDet.image_digest} />
                        </dd>
                      </div>
                    ) : null}
                  </dl>
                ) : null}

                <div className="flex flex-wrap items-center gap-3 text-sm">
                  {activeDet.linked_finding_id ? (
                    <Link
                      to={'/findings/' + activeDet.linked_finding_id}
                      className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                    >
                      Linked finding
                      <ArrowSquareOut size={14} aria-hidden="true" />
                    </Link>
                  ) : null}
                  {activeDet.case_id ? (
                    <Link
                      to={'/cases/' + activeDet.case_id}
                      className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                    >
                      Linked case
                      <ArrowSquareOut size={14} aria-hidden="true" />
                    </Link>
                  ) : null}
                </div>

                <ProcessLineageTree
                  chain={activeDet.process_chain}
                  onCopy={() => props.onCopyLineage(activeDet.process_chain)}
                />

                {props.canTriage ? (
                  <div
                    className="flex flex-col gap-2 border-t border-line pt-3"
                    aria-label="Runtime detection triage actions"
                  >
                    <p className="tag-type text-muted">Triage actions</p>
                    <div className="flex flex-wrap gap-2">
                      {!activeDet.case_id ? (
                        <Button
                          busy={props.actionBusy}
                          busyLabel="Promoting..."
                          onClick={() =>
                            props.onUpdateDetection(
                              activeDet.id,
                              activeDet.status === 'open' ? 'investigating' : activeDet.status,
                              true
                            )
                          }
                        >
                          Promote to case
                        </Button>
                      ) : null}
                      {activeDet.status !== 'investigating' ? (
                        <Button
                          busy={props.actionBusy}
                          onClick={() => props.onUpdateDetection(activeDet.id, 'investigating')}
                        >
                          Investigate
                        </Button>
                      ) : null}
                      {activeDet.status !== 'mitigated' ? (
                        <Button
                          busy={props.actionBusy}
                          onClick={() => props.onUpdateDetection(activeDet.id, 'mitigated')}
                        >
                          Mark mitigated
                        </Button>
                      ) : null}
                      {activeDet.status !== 'resolved' ? (
                        <Button
                          busy={props.actionBusy}
                          onClick={() => props.onUpdateDetection(activeDet.id, 'resolved')}
                        >
                          Resolve
                        </Button>
                      ) : null}
                      {activeDet.status !== 'false_positive' ? (
                        <Button
                          busy={props.actionBusy}
                          onClick={() => props.onUpdateDetection(activeDet.id, 'false_positive')}
                        >
                          False positive
                        </Button>
                      ) : null}
                    </div>
                  </div>
                ) : (
                  <p className="border-t border-line pt-3 text-xs text-muted">
                    Read-only access. Signed-in triage operators can update detection status or
                    promote detections to a case.
                  </p>
                )}

                <details className="border-t border-line pt-2">
                  <summary className="cursor-pointer text-xs font-medium text-ink">
                    Runtime evidence (JSON)
                  </summary>
                  <pre className="parity-pre mt-2">
                    <Text
                      value={{
                        untrusted: true,
                        text: prettyJson(activeDet.runtime_evidence.text),
                      }}
                    />
                  </pre>
                </details>
              </div>
            )}
          </aside>
        </div>
      ) : null}

      {props.subTab === 'sensors' ? (
        <section className="parity-panel" aria-label="Registered EDR sensors fleet">
          <div className="parity-panel-head">
            <h3 className="text-base font-semibold">Sensors fleet</h3>
            <StatusPill tone={fleetState.tone} dot>
              {fleetState.label}
            </StatusPill>
          </div>

          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Producer" htmlFor={sensorProdId}>
                <select
                  ref={sensorFilterRef}
                  id={sensorProdId}
                  className={INPUT}
                  value={props.sensorProducer}
                  onChange={(e) => props.onSensorProducerChange(e.target.value)}
                >
                  <option value="">All producers</option>
                  {EDR_PRODUCERS.map((prod) => (
                    <option key={prod} value={prod}>
                      {edrProducerLabel(prod)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Sensor status" htmlFor={sensorStatId}>
                <select
                  id={sensorStatId}
                  className={INPUT}
                  value={props.sensorStatus}
                  onChange={(e) => props.onSensorStatusChange(e.target.value)}
                >
                  <option value="">All statuses</option>
                  {EDR_SENSOR_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {label(st)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            {hasSensorFilters ? (
              <Button
                onClick={() => {
                  props.onClearSensorFilters();
                  sensorFilterRef.current?.focus();
                }}
              >
                Clear filters
              </Button>
            ) : null}
          </div>

          <TableFrame label="Registered eBPF and EDR sensors">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Host and sensor
                </th>
                <th scope="col" className={TH}>
                  Producer
                </th>
                <th scope="col" className={TH}>
                  Kernel and arch
                </th>
                <th scope="col" className={TH}>
                  Active eBPF tracepoints
                </th>
                <th scope="col" className={TH}>
                  Ingested / dropped
                </th>
                <th scope="col" className={TH}>
                  Status
                </th>
                <th scope="col" className={TH}>
                  Last heartbeat (UTC)
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={7}
                loading={props.sensorsLoading && props.sensors === null}
                error={
                  props.sensorsError && !props.notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={props.sensorsError}
                        surface="page"
                        capability="edr.sensors_list"
                        analytics={analytics}
                      />
                      <Button onClick={props.onReloadSensors}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!props.sensorsLoading && sensorItems.length === 0}
                emptyText={
                  hasSensorFilters
                    ? 'No sensors match these filters. Clear the filters to inspect all registered sensors.'
                    : 'No sensors reporting. Start the opt-in Panoptes eBPF DaemonSet or configure a Tetragon, Falco, or auditd forwarder to stream heartbeats to /v1/edr/heartbeat.'
                }
              />
              {sensorItems.map((sensor) => {
                const dropped = hasNonZeroCount(sensor.events_dropped);
                return (
                  <tr key={sensor.id}>
                    <DataCell label="Host and sensor" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={sensor.hostname} />
                      </div>
                      <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                        {sensor.sensor_key} (v{sensor.sensor_version})
                      </div>
                    </DataCell>
                    <DataCell label="Producer" className={TD}>
                      <StatusPill>{edrProducerLabel(sensor.producer)}</StatusPill>
                    </DataCell>
                    <DataCell label="Kernel and arch" className={TD + ' font-mono text-xs'}>
                      <div className="text-ink [overflow-wrap:anywhere]">
                        {sensor.os_kernel ? <Text value={sensor.os_kernel} /> : 'Unknown kernel'}
                      </div>
                      <div className="text-muted">{sensor.arch ?? 'unknown'}</div>
                    </DataCell>
                    <DataCell label="Active eBPF tracepoints" className={TD}>
                      {sensor.ebpf_programs.length === 0 ? (
                        <span className="text-xs text-muted">None reported</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {sensor.ebpf_programs.map((prog) => (
                            <span
                              key={prog}
                              className="rounded border border-line bg-page px-1.5 py-0.5 font-mono text-xs text-ink"
                            >
                              {prog}
                            </span>
                          ))}
                        </div>
                      )}
                    </DataCell>
                    <DataCell label="Ingested / dropped" className={TD + ' font-mono text-xs'}>
                      <div className="text-ink">{formatBigCount(sensor.events_ingested)} in</div>
                      <div className={dropped ? 'text-danger' : 'text-muted'}>
                        {formatBigCount(sensor.events_dropped)} dropped
                      </div>
                    </DataCell>
                    <DataCell label="Status" className={TD}>
                      <StatusPill tone={edrSensorStatusTone(sensor.status)} dot>
                        {label(sensor.status)}
                      </StatusPill>
                    </DataCell>
                    <DataCell
                      label="Last heartbeat (UTC)"
                      className={TD + ' whitespace-nowrap font-mono text-xs'}
                    >
                      {formatTime(sensor.last_heartbeat_at)}
                    </DataCell>
                  </tr>
                );
              })}
            </tbody>
          </TableFrame>
        </section>
      ) : null}

      {props.subTab === 'events' ? (
        <section className="parity-panel" aria-label="Partition-pruned kernel telemetry">
          <div className="parity-panel-head">
            <h3 className="inline-flex items-center gap-1.5 text-base font-semibold">
              <Pulse size={16} aria-hidden="true" />
              Kernel telemetry stream
            </h3>
            <span className="font-mono text-xs text-muted">Partition-pruned edr_events query</span>
          </div>

          <div className="parity-filters">
            <div className="parity-field">
              <Field label="Window" htmlFor={evWindowId}>
                <select
                  id={evWindowId}
                  className={INPUT}
                  value={props.evWindow}
                  onChange={(e) => props.onEvWindowChange(e.target.value)}
                >
                  {EDR_TELEMETRY_WINDOWS.map((w) => (
                    <option key={w.key} value={w.key}>
                      {w.label}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field-wide">
              <Field label="Hostname" htmlFor={evHostId}>
                <input
                  ref={evFilterRef}
                  id={evHostId}
                  type="search"
                  className={INPUT + ' ph-no-capture'}
                  placeholder="Filter by hostname"
                  maxLength={255}
                  value={props.evHost}
                  onChange={(e) => props.onEvHostChange(e.target.value)}
                />
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Event kind" htmlFor={evKindId}>
                <select
                  id={evKindId}
                  className={INPUT}
                  value={props.evKind}
                  onChange={(e) => props.onEvKindChange(e.target.value)}
                >
                  <option value="">All event kinds</option>
                  {EDR_EVENT_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {label(kind)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <div className="parity-field">
              <Field label="Severity" htmlFor={evSevId}>
                <select
                  id={evSevId}
                  className={INPUT}
                  value={props.evSeverity}
                  onChange={(e) => props.onEvSeverityChange(e.target.value)}
                >
                  <option value="">All severities</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {label(s)}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            {hasEvFilters ? (
              <Button
                onClick={() => {
                  props.onClearEvFilters();
                  evFilterRef.current?.focus();
                }}
              >
                Clear filters
              </Button>
            ) : null}
          </div>

          <TableFrame label="Recent kernel telemetry events">
            <thead>
              <tr>
                <th scope="col" className={TH}>
                  Observed (UTC)
                </th>
                <th scope="col" className={TH}>
                  Host and producer
                </th>
                <th scope="col" className={TH}>
                  Kind and severity
                </th>
                <th scope="col" className={TH}>
                  Process
                </th>
                <th scope="col" className={TH}>
                  Target or network
                </th>
              </tr>
            </thead>
            <tbody className="ph-no-capture">
              <TableState
                columns={5}
                loading={props.eventsLoading && props.events === null}
                error={
                  props.eventsError && !props.notWired ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <ErrorNotice
                        code={props.eventsError}
                        surface="page"
                        capability="edr.events_search"
                        analytics={analytics}
                      />
                      <Button onClick={props.onReloadEvents}>Retry</Button>
                    </div>
                  ) : null
                }
                empty={!props.eventsLoading && eventItems.length === 0}
                emptyText={
                  hasEvFilters
                    ? 'No kernel events match these filters in the selected time window.'
                    : 'No kernel telemetry events recorded in this time window.'
                }
              />
              {eventItems.map((ev) => (
                <tr key={ev.id + '-' + ev.observed_at}>
                  <DataCell
                    label="Observed (UTC)"
                    className={TD + ' whitespace-nowrap font-mono text-xs'}
                  >
                    {formatTime(ev.observed_at)}
                  </DataCell>
                  <DataCell label="Host and producer" className={TD + ' font-mono text-xs'}>
                    <div className="text-ink [overflow-wrap:anywhere]">
                      <Text value={ev.hostname} />
                    </div>
                    <div className="text-muted">{edrProducerLabel(ev.producer)}</div>
                  </DataCell>
                  <DataCell label="Kind and severity" className={TD}>
                    <div className="flex flex-col items-start gap-1">
                      <Mark value={ev.severity} />
                      <span className="font-mono text-xs text-muted">{label(ev.event_kind)}</span>
                    </div>
                  </DataCell>
                  <DataCell label="Process" className={TD + ' font-mono text-xs'}>
                    <div className="font-medium text-ink [overflow-wrap:anywhere]">
                      <Text value={ev.comm} /> (pid {ev.pid}, ppid {ev.ppid}, uid {ev.uid})
                    </div>
                    {ev.exe ? (
                      <div className="text-muted [overflow-wrap:anywhere]">
                        <Text value={ev.exe} />
                      </div>
                    ) : null}
                    {ev.cmdline ? (
                      <div className="text-ink [overflow-wrap:anywhere]">
                        <Text value={ev.cmdline} />
                      </div>
                    ) : null}
                  </DataCell>
                  <DataCell label="Target or network" className={TD + ' font-mono text-xs'}>
                    {ev.target_path ? (
                      <div className="text-ink [overflow-wrap:anywhere]">
                        <Text value={ev.target_path} />
                      </div>
                    ) : null}
                    {ev.dest_ip ? (
                      <div className="text-ink">
                        {ev.dest_ip}
                        {ev.dest_port !== null ? ':' + String(ev.dest_port) : ''}
                      </div>
                    ) : null}
                    {ev.syscall ? <div className="text-muted">syscall: {ev.syscall}</div> : null}
                    {!ev.target_path && !ev.dest_ip && !ev.syscall ? (
                      <span className="text-muted">None</span>
                    ) : null}
                  </DataCell>
                </tr>
              ))}
            </tbody>
          </TableFrame>
        </section>
      ) : null}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Connected Workspace Container
// ---------------------------------------------------------------------------

export function EdrWorkspace(): ReactNode {
  const { api, account } = useApp();
  const canTriage = canTriageEdrRole(account.role);

  const [subTab, setSubTab] = useState<EdrSubTab>('detections');

  // Detection filters
  const [detStatus, setDetStatus] = useState('');
  const [detSeverity, setDetSeverity] = useState('');
  const [detHost, setDetHost] = useState('');
  const [selectedDetId, setSelectedDetId] = useState<string | null>(null);

  // Sensor filters
  const [sensorProducer, setSensorProducer] = useState('');
  const [sensorStatus, setSensorStatus] = useState('');

  // Kernel event filters
  const [evHost, setEvHost] = useState('');
  const [evKind, setEvKind] = useState('');
  const [evSeverity, setEvSeverity] = useState('');
  const [evWindow, setEvWindow] = useState('24h');
  const [evAnchorMs, setEvAnchorMs] = useState(() => Date.now());

  const action = useAction();

  const sensorsInput = useMemo(() => {
    const req: Record<string, unknown> = { limit: 100 };
    if (sensorProducer) req.producer = sensorProducer;
    if (sensorStatus) req.status = sensorStatus;
    return req;
  }, [sensorProducer, sensorStatus]);

  const detectionsInput = useMemo(() => {
    const req: Record<string, unknown> = { limit: 100 };
    if (detStatus) req.status = detStatus;
    if (detSeverity) req.severity = detSeverity;
    const host = detHost.trim();
    if (host) req.hostname = host;
    return req;
  }, [detStatus, detSeverity, detHost]);

  const eventsInput = useMemo(() => {
    const hours = EDR_TELEMETRY_WINDOWS.find((w) => w.key === evWindow)?.hours ?? 24;
    const since = new Date(evAnchorMs - hours * 3_600_000).toISOString();
    const req: Record<string, unknown> = { since, limit: 100 };
    const host = evHost.trim();
    if (host) req.hostname = host;
    if (evKind) req.event_kind = evKind;
    if (evSeverity) req.severity = evSeverity;
    return req;
  }, [evHost, evKind, evSeverity, evWindow, evAnchorMs]);

  const sensorsLoad = useLoad(
    () => api.call('edr.sensors_list', sensorsInput, edrSensorsListSchema),
    `${account.id}:edr-sensors:${JSON.stringify(sensorsInput)}`
  );

  const detectionsLoad = useLoad(
    () => api.call('edr.detections_list', detectionsInput, edrDetectionsListSchema),
    `${account.id}:edr-detections:${JSON.stringify(detectionsInput)}`
  );

  const eventsLoad = useLoad(
    () => api.call('edr.events_search', eventsInput, edrEventsSearchSchema),
    `${account.id}:edr-events:${JSON.stringify(eventsInput)}`,
    { enabled: subTab === 'events' }
  );

  const notWired =
    isCapabilityNotWired(sensorsLoad.error) && isCapabilityNotWired(detectionsLoad.error);

  function refreshAll(): void {
    sensorsLoad.reload();
    detectionsLoad.reload();
    setEvAnchorMs(Date.now());
    if (subTab === 'events') eventsLoad.reload();
  }

  function copySummary(): void {
    const md = buildEdrSummaryMarkdown(sensorsLoad.data, detectionsLoad.data);
    void copyTextSafely(md).then((outcome) => {
      if (outcome === 'copied' || outcome === 'fallback') {
        action.announce('Copied EDR summary as Markdown.');
      } else {
        action.announce('Clipboard unavailable in this browser.');
      }
    });
  }

  function copyLineage(chain: readonly EdrProcessChainNode[]): void {
    const text = formatProcessLineageText(chain);
    void copyTextSafely(text).then((outcome) => {
      if (outcome === 'copied' || outcome === 'fallback') {
        action.announce('Copied process lineage tree.');
      } else {
        action.announce('Clipboard unavailable in this browser.');
      }
    });
  }

  function updateDetection(id: string, status: EdrDetectionStatus, promoteToCase = false): void {
    action.run(async () => {
      const res = await api.call(
        'edr.detection_update',
        { id, status, ...(promoteToCase ? { promote_to_case: true } : {}) },
        edrDetectionUpdateResultSchema
      );
      detectionsLoad.reload();
      if (promoteToCase && res.case_id) {
        return `Promoted runtime detection to case ${res.case_id.slice(0, 8)} (${label(res.status)}).`;
      }
      return `Updated runtime detection status to ${label(res.status)}.`;
    });
  }

  return (
    <EdrWorkspaceView
      subTab={subTab}
      onSubTabChange={setSubTab}
      canTriage={canTriage}
      notWired={notWired}
      sensors={sensorsLoad.data}
      sensorsLoading={sensorsLoad.loading}
      sensorsError={sensorsLoad.error}
      onReloadSensors={sensorsLoad.reload}
      detections={detectionsLoad.data}
      detectionsLoading={detectionsLoad.loading}
      detectionsError={detectionsLoad.error}
      onReloadDetections={detectionsLoad.reload}
      events={eventsLoad.data}
      eventsLoading={eventsLoad.loading}
      eventsError={eventsLoad.error}
      onReloadEvents={eventsLoad.reload}
      detStatus={detStatus}
      onDetStatusChange={setDetStatus}
      detSeverity={detSeverity}
      onDetSeverityChange={setDetSeverity}
      detHost={detHost}
      onDetHostChange={setDetHost}
      onClearDetFilters={() => {
        setDetStatus('');
        setDetSeverity('');
        setDetHost('');
      }}
      selectedDetId={selectedDetId}
      onSelectDet={setSelectedDetId}
      sensorProducer={sensorProducer}
      onSensorProducerChange={setSensorProducer}
      sensorStatus={sensorStatus}
      onSensorStatusChange={setSensorStatus}
      onClearSensorFilters={() => {
        setSensorProducer('');
        setSensorStatus('');
      }}
      evHost={evHost}
      onEvHostChange={setEvHost}
      evKind={evKind}
      onEvKindChange={setEvKind}
      evSeverity={evSeverity}
      onEvSeverityChange={setEvSeverity}
      evWindow={evWindow}
      onEvWindowChange={setEvWindow}
      onClearEvFilters={() => {
        setEvHost('');
        setEvKind('');
        setEvSeverity('');
        setEvWindow('24h');
      }}
      onRefreshAll={refreshAll}
      onCopySummary={copySummary}
      onCopyLineage={copyLineage}
      onUpdateDetection={updateDetection}
      actionBusy={action.busy}
      actionFeedback={action.feedback}
    />
  );
}
