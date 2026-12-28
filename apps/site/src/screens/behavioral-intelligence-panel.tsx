// Behavioral Intelligence & Pattern Analytics UI across /detections, /cases/:id, and /identity.
// Consumes deterministic local ML capabilities (behavior.*) with zero raw hex colors,
// strict UntrustedText (<Text />) wrapping, .ph-no-capture privacy boundaries, and role gating.

import {
  ArrowUpRight,
  CaretRight,
  ChartBar,
  Gauge,
  Play,
  ShieldWarning,
  UsersThree,
} from '@phosphor-icons/react';
import type { IdentityKind, UntrustedText } from '@panoptes/core';
import {
  BEHAVIORAL_CAMPAIGN_STATUSES,
  BEHAVIORAL_INSIGHT_STATUSES,
  BEHAVIORAL_PATTERN_CLASSES,
  BEHAVIORAL_SUBJECT_KINDS,
  BEHAVIORAL_WINDOWS,
  type BehavioralCampaignStatus,
  type BehavioralInsightStatus,
  type BehavioralPatternClass,
  type BehavioralSubjectKind,
  type BehavioralWindow,
} from '@panoptes/core/behavioral-patterns';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { errorCodeOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { identitiesOfKeys, type IdentityRef } from '../identity.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Field, INPUT, Link, Mark, Text, useApp } from '../ui.js';
import { KpiStrip, StatusPill, type Tone } from './parity-ui.js';
import { isCapabilityNotWired } from './parity-v2-api.js';
import './parity-v2.css';
import { actionLink, bar, outside } from './workflow-ui.js';

// ---------------------------------------------------------------------------
// 1. Client Zod Contracts (synchronized with @panoptes/capabilities behavior.*)
// ---------------------------------------------------------------------------

export const behaviorModelInfoClientSchema = z.object({
  model_version: z.string(),
  weights_sha256: z.string(),
  feature_count: z.int().min(1),
  pattern_classes: z.array(z.string()),
  inference_mode: z.literal('deterministic_local_zero_egress'),
  cost_micros: z.literal(0),
  metrics: z.object({
    macro_f1: z.number(),
    calibration_ece: z.number(),
    hard_negative_fpr: z.number(),
    ood_auroc: z.number(),
  }),
});
export type BehaviorModelInfoClient = z.output<typeof behaviorModelInfoClientSchema>;

export const behaviorAnalyzeResultClientSchema = z.object({
  window: z.enum(BEHAVIORAL_WINDOWS),
  profiles_updated: z.int().min(0),
  insights_upserted: z.int().min(0),
  campaigns_upserted: z.int().min(0),
  model_version: z.string(),
});
export type BehaviorAnalyzeResultClient = z.output<typeof behaviorAnalyzeResultClientSchema>;

export const behavioralAttributionClientSchema = z.object({
  feature: z.string(),
  value: z.number(),
  attribution: z.number(),
  direction: z.enum(['risk_up', 'risk_down', 'neutral']),
});
export type BehavioralAttributionClient = z.output<typeof behavioralAttributionClientSchema>;

export const behavioralInsightViewClientSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: outside,
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int().min(0).max(100),
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  markov_surprise: z.number().min(0).max(1),
  beaconing_score: z.number().min(0).max(1),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: outside,
  summary: outside,
  feature_attributions: z.array(behavioralAttributionClientSchema),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  reviewed_at: z.string().nullable(),
  review_note: outside.nullable(),
});
export type BehavioralInsightViewClient = z.output<typeof behavioralInsightViewClientSchema>;

export const behavioralInsightDetailClientSchema = behavioralInsightViewClientSchema.extend({
  evidence: outside,
  event_ids: z.array(z.string()),
});
export type BehavioralInsightDetailClient = z.output<typeof behavioralInsightDetailClientSchema>;

export const behaviorInsightsListClientSchema = z.object({
  items: z.array(behavioralInsightViewClientSchema),
  total: z.int().min(0),
  open_count: z.int().min(0),
  high_or_critical_count: z.int().min(0),
});
export type BehaviorInsightsListClient = z.output<typeof behaviorInsightsListClientSchema>;

export const behaviorInsightReviewClientSchema = z.object({
  id: z.guid(),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  reviewed_at: z.string(),
});
export type BehaviorInsightReviewClient = z.output<typeof behaviorInsightReviewClientSchema>;

export const behaviorInsightPromoteClientSchema = z.object({
  insight_id: z.guid(),
  case_id: z.guid(),
  status: z.literal('promoted_to_case'),
});
export type BehaviorInsightPromoteClient = z.output<typeof behaviorInsightPromoteClientSchema>;

export const behavioralCampaignViewClientSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: outside,
  summary: outside,
  confidence: z.number().min(0).max(1),
  shared_indicators: outside,
  actor_keys: z.array(outside),
  insight_count: z.int().min(0),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
});
export type BehavioralCampaignViewClient = z.output<typeof behavioralCampaignViewClientSchema>;

export const behaviorCampaignsListClientSchema = z.object({
  items: z.array(behavioralCampaignViewClientSchema),
});
export type BehaviorCampaignsListClient = z.output<typeof behaviorCampaignsListClientSchema>;

export const behavioralProfileViewClientSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: outside,
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int().min(0).max(100),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number().min(0).max(1),
  autoencoder_error: z.number().min(0),
  top_attributions: z.array(behavioralAttributionClientSchema),
  baseline_deviations: outside,
  model_version: z.string(),
  event_count: z.int().min(0),
  computed_at: z.string(),
});
export type BehavioralProfileViewClient = z.output<typeof behavioralProfileViewClientSchema>;

export const behaviorProfileGetClientSchema = z.object({
  profile: behavioralProfileViewClientSchema.nullable(),
  recent_insights: z.array(behavioralInsightViewClientSchema),
});
export type BehaviorProfileGetClient = z.output<typeof behaviorProfileGetClientSchema>;

// ---------------------------------------------------------------------------
// 2. Pure Display, Calibration, Role-Gating & Safe Formatting Helpers
// ---------------------------------------------------------------------------

const PATTERN_CLASS_LABELS: Readonly<Record<BehavioralPatternClass, string>> = {
  benign_routine: 'Benign routine',
  credential_stuffing_spray: 'Credential stuffing / spray',
  impossible_travel_hijack: 'Impossible travel hijack',
  privilege_escalation_chain: 'Privilege escalation chain',
  data_exfiltration_staging: 'Data exfiltration staging',
  lateral_token_abuse: 'Lateral token abuse',
  persistence_backdoor_install: 'Persistence / backdoor install',
  defense_evasion_tamper: 'Defense evasion / tamper',
  automated_scraping_beaconing: 'Automated scraping / beaconing',
  supply_chain_deploy_abuse: 'Supply-chain / deploy abuse',
  webhook_replay_flood: 'Webhook replay flood',
  insider_slow_burn_drift: 'Insider slow-burn drift',
};

const INSIGHT_STATUS_LABELS: Readonly<Record<BehavioralInsightStatus, string>> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  dismissed: 'Dismissed',
  promoted_to_case: 'Promoted to case',
};

const CAMPAIGN_STATUS_LABELS: Readonly<Record<BehavioralCampaignStatus, string>> = {
  active: 'Active',
  monitoring: 'Monitoring',
  resolved: 'Resolved',
};

const WINDOW_LABELS: Readonly<Record<BehavioralWindow, string>> = {
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
  '90d': 'Last 90 days',
};

const FEATURE_LABELS: Readonly<Record<string, string>> = {
  event_count_log1p: 'Event volume (log1p)',
  window_duration_hours: 'Window duration (hours)',
  events_per_hour_log1p: 'Events per hour (log1p)',
  baseline_velocity_ratio: 'Baseline velocity ratio',
  baseline_mad_zscore: 'Baseline MAD z-score',
  peer_velocity_ratio: 'Peer velocity ratio',
  has_baseline_history: 'Baseline history present',
  failure_ratio: 'Failure ratio',
  denied_ratio: 'Denied ratio',
  auth_failure_count_log1p: 'Auth failures (log1p)',
  distinct_actions_ratio: 'Distinct actions ratio',
  action_entropy: 'Action entropy',
  target_entropy: 'Target entropy',
  distinct_targets_log1p: 'Distinct targets (log1p)',
  distinct_networks_log1p: 'Distinct networks (log1p)',
  distinct_countries_log1p: 'Distinct countries (log1p)',
  distinct_asns_log1p: 'Distinct ASNs (log1p)',
  distinct_user_agents_log1p: 'Distinct user agents (log1p)',
  novel_country_ratio: 'Novel country ratio',
  novel_asn_ratio: 'Novel ASN ratio',
  novel_network_ratio: 'Novel network ratio',
  threat_list_hit_ratio: 'Threat list hit ratio',
  circadian_anomaly_score: 'Circadian anomaly score',
  off_hours_ratio: 'Off-hours ratio',
  inter_arrival_cv: 'Inter-arrival CV',
  beaconing_regularity: 'Beaconing regularity',
  burstiness_fano: 'Burstiness (Fano factor)',
  impossible_travel_score: 'Impossible travel score',
  markov_transition_surprise: 'Markov transition surprise',
  kill_chain_depth: 'Kill-chain depth',
  priv_action_ratio: 'Privileged action ratio',
  exfil_action_ratio: 'Exfiltration action ratio',
  persistence_action_ratio: 'Persistence action ratio',
  evasion_destructive_ratio: 'Evasion / destructive ratio',
  is_privileged_actor: 'Privileged actor weight',
  cross_actor_campaign_signal: 'Cross-actor campaign signal',
};

/** Benign autoencoder validation MSE percentiles (Head B p99 and p99.9). */
export const AUTOENCODER_WARN_MSE = 0.35;
export const AUTOENCODER_OOD_MSE = 0.53;

export interface ResidualDisplay {
  readonly label: string;
  readonly tone: Tone;
  readonly dot: boolean;
}

export interface AttributionBarItem {
  readonly item: BehavioralAttributionClient;
  readonly widthPct: number;
  readonly tone: Tone;
  readonly directionLabel: string;
  readonly signedText: string;
}

export function patternClassLabel(patternClass: BehavioralPatternClass): string {
  return PATTERN_CLASS_LABELS[patternClass];
}

export function patternClassTone(patternClass: BehavioralPatternClass): Tone {
  switch (patternClass) {
    case 'benign_routine':
      return 'neutral';
    case 'impossible_travel_hijack':
    case 'privilege_escalation_chain':
    case 'data_exfiltration_staging':
    case 'persistence_backdoor_install':
    case 'defense_evasion_tamper':
    case 'supply_chain_deploy_abuse':
      return 'stop';
    case 'credential_stuffing_spray':
    case 'lateral_token_abuse':
    case 'automated_scraping_beaconing':
    case 'webhook_replay_flood':
    case 'insider_slow_burn_drift':
      return 'warn';
  }
}

export function insightStatusLabel(status: BehavioralInsightStatus): string {
  return INSIGHT_STATUS_LABELS[status];
}

export function insightStatusTone(status: BehavioralInsightStatus): Tone {
  switch (status) {
    case 'open':
      return 'warn';
    case 'promoted_to_case':
      return 'signal';
    case 'acknowledged':
    case 'dismissed':
      return 'neutral';
  }
}

export function campaignStatusLabel(status: BehavioralCampaignStatus): string {
  return CAMPAIGN_STATUS_LABELS[status];
}

export function campaignStatusTone(status: BehavioralCampaignStatus): Tone {
  switch (status) {
    case 'active':
      return 'stop';
    case 'monitoring':
      return 'warn';
    case 'resolved':
      return 'neutral';
  }
}

export function anomalyScoreTone(score: number): Tone {
  if (score >= 80) return 'stop';
  if (score >= 50) return 'warn';
  return 'neutral';
}

export function autoencoderResidualDisplay(error: number): ResidualDisplay {
  const safe = Number.isFinite(error) && error >= 0 ? error : 0;
  if (safe >= AUTOENCODER_OOD_MSE) {
    return { label: 'OOD anomaly', tone: 'stop', dot: true };
  }
  if (safe >= AUTOENCODER_WARN_MSE) {
    return { label: 'OOD anomaly (elevated)', tone: 'warn', dot: false };
  }
  return { label: 'In-distribution', tone: 'neutral', dot: false };
}

export function formatConfidencePct(ratio: number): string {
  const clamped = Number.isFinite(ratio) ? Math.max(0, Math.min(1, ratio)) : 0;
  const pct = Math.round(clamped * 1000) / 10;
  return Number.isInteger(pct) ? `${pct.toFixed(0)}%` : `${pct.toFixed(1)}%`;
}

export function formatMetricValue(value: number, digits = 4): string {
  const safe = Number.isFinite(value) ? value : 0;
  return safe.toFixed(digits);
}

export function formatFeatureName(feature: string): string {
  return FEATURE_LABELS[feature] ?? label(feature);
}

export function formatKillChainStage(stage: string): string {
  return label(stage.replaceAll('-', '_'));
}

export function attributionBarWidths(
  attributions: readonly BehavioralAttributionClient[]
): readonly AttributionBarItem[] {
  const topFive = attributions.slice(0, 5);
  const maxAbs = topFive.reduce(
    (best, entry) =>
      Math.max(best, Math.abs(Number.isFinite(entry.attribution) ? entry.attribution : 0)),
    0
  );
  return topFive.map((item) => {
    const raw = Number.isFinite(item.attribution) ? item.attribution : 0;
    const mag = Math.abs(raw);
    const widthPct = maxAbs > 0 ? Math.max(6, Math.min(100, Math.round((mag / maxAbs) * 100))) : 0;
    const tone: Tone =
      item.direction === 'risk_up' ? 'stop' : item.direction === 'risk_down' ? 'go' : 'neutral';
    const directionLabel =
      item.direction === 'risk_up'
        ? 'Risk up'
        : item.direction === 'risk_down'
          ? 'Risk down'
          : 'Neutral';
    const signedText = `${raw >= 0 ? '+' : ''}${raw.toFixed(3)}`;
    return { item, widthPct, tone, directionLabel, signedText };
  });
}

export function mapIdentityKindToBehavioralSubject(
  kind: IdentityKind
): BehavioralSubjectKind | null {
  switch (kind) {
    case 'user':
    case 'api_key':
    case 'share_link':
      return kind;
    case 'organisation':
      return null;
  }
}

/** Only administrators trigger on-demand behavioral window runs from the console. */
export function canRunBehavioralAnalysis(role: string): boolean {
  return role === 'admin';
}

/** View-only (read) users never see review or case-promotion buttons. */
export function canTriageBehavioralInsights(role: string): boolean {
  return role === 'admin' || role === 'member';
}

export function dedupeBehavioralInsights(
  lists: readonly (readonly BehavioralInsightViewClient[])[]
): BehavioralInsightViewClient[] {
  const byId = new Map<string, BehavioralInsightViewClient>();
  for (const list of lists) {
    for (const item of list) {
      if (!byId.has(item.id)) byId.set(item.id, item);
    }
  }
  return [...byId.values()].sort(
    (a, b) =>
      b.anomaly_score - a.anomaly_score ||
      Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at) ||
      a.id.localeCompare(b.id)
  );
}

export interface UntrustedSummaryPair {
  readonly key: string;
  readonly value: UntrustedText;
}

/**
 * Parses a JSON-encoded untrusted object into labeled UntrustedText pairs so every rendered
 * value continues to flow strictly through <Text value={...} />.
 */
export function parseStructuredSummaryPairs(
  untrustedJsonText: string
): readonly UntrustedSummaryPair[] | null {
  try {
    const parsed: unknown = JSON.parse(untrustedJsonText);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const entries = Object.entries(parsed as Record<string, unknown>);
    if (entries.length === 0) return [];
    const pairs: UntrustedSummaryPair[] = [];
    for (const [key, raw] of entries) {
      if (raw === null || raw === undefined) continue;
      if (Array.isArray(raw)) {
        if (raw.length === 0) continue;
        pairs.push({
          key: label(key),
          value: {
            untrusted: true,
            text: raw
              .map((entry) => (typeof entry === 'string' ? entry : JSON.stringify(entry)))
              .join(', '),
          },
        });
      } else if (typeof raw === 'string' || typeof raw === 'number' || typeof raw === 'boolean') {
        pairs.push({
          key: label(key),
          value: { untrusted: true, text: String(raw) },
        });
      } else {
        pairs.push({
          key: label(key),
          value: { untrusted: true, text: JSON.stringify(raw) },
        });
      }
    }
    return pairs;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 3. Shared Sub-Components
// ---------------------------------------------------------------------------

function AnomalyScoreMeter({ score }: { score: number }): ReactNode {
  const safe = Math.max(0, Math.min(100, Math.round(Number.isFinite(score) ? score : 0)));
  const tone = anomalyScoreTone(safe);
  return (
    <div className="min-w-0 space-y-1">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <span className="font-medium text-muted">Anomaly score</span>
        <span className="font-mono font-semibold tabular-nums text-ink">{safe} / 100</span>
      </div>
      <div
        className="sla-bar"
        role="progressbar"
        aria-label="Anomaly score"
        aria-valuenow={safe}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuetext={`${safe} out of 100`}
      >
        <div className="sla-fill" data-tone={tone} style={{ width: `${safe}%` }} />
      </div>
    </div>
  );
}

function AttributionBars({
  attributions,
}: {
  attributions: readonly BehavioralAttributionClient[];
}): ReactNode {
  const bars = attributionBarWidths(attributions);
  if (bars.length === 0) {
    return <p className="text-xs text-muted">No feature attributions recorded for this window.</p>;
  }
  return (
    <ul className="space-y-2" aria-label="Top feature attributions">
      {bars.map(({ item, widthPct, tone, directionLabel, signedText }) => (
        <li key={item.feature} className="min-w-0 space-y-1 text-xs">
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-baseline">
            <span className="min-w-0 font-medium text-ink [overflow-wrap:anywhere]">
              {formatFeatureName(item.feature)}{' '}
              <span className="font-mono text-muted">({formatMetricValue(item.value, 2)})</span>
            </span>
            <span className="font-mono tabular-nums text-muted">
              {directionLabel} {signedText}
            </span>
          </div>
          <div
            className="sla-bar"
            role="progressbar"
            aria-label={`${formatFeatureName(item.feature)} attribution`}
            aria-valuenow={widthPct}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuetext={`${directionLabel} ${signedText}`}
          >
            <div className="sla-fill" data-tone={tone} style={{ width: `${widthPct}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function StructuredUntrustedDetails({
  value,
  emptyText,
}: {
  value: UntrustedText;
  emptyText: string;
}): ReactNode {
  const pairs = parseStructuredSummaryPairs(value.text);
  if (pairs === null) {
    return (
      <p className="font-mono text-xs text-ink [overflow-wrap:anywhere]">
        <Text value={value} />
      </p>
    );
  }
  if (pairs.length === 0) {
    return <p className="text-xs text-muted">{emptyText}</p>;
  }
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
      {pairs.map((pair) => (
        <div key={pair.key} className="min-w-0">
          <dt className="text-muted">{pair.key}</dt>
          <dd className="font-mono text-ink [overflow-wrap:anywhere]">
            <Text value={pair.value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function InsightEvidenceDisclosure({ insightId }: { insightId: string }): ReactNode {
  const { api, analytics } = useApp();
  const [open, setOpen] = useState(false);
  const detailLoad = useLoad(
    () => api.call('behavior.insight_get', { id: insightId }, behavioralInsightDetailClientSchema),
    `behavior-insight-detail:${insightId}`,
    { enabled: open }
  );

  return (
    <details
      className="rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 font-medium text-ink [&::-webkit-details-marker]:hidden">
        <CaretRight size={14} aria-hidden="true" />
        Evidence payload
      </summary>
      <div className="mt-2 space-y-2">
        {detailLoad.error ? (
          isCapabilityNotWired(detailLoad.error) ? (
            <p className="text-muted">Detailed evidence lookup is not enabled on this server.</p>
          ) : (
            <ErrorNotice
              code={detailLoad.error}
              surface="page"
              capability="behavior.insight_get"
              analytics={analytics}
            />
          )
        ) : !detailLoad.data ? (
          <p role="status" className="text-muted">
            Loading evidence...
          </p>
        ) : (
          <>
            <p className="font-mono text-muted">
              Supporting events: {detailLoad.data.event_ids.length}
            </p>
            <pre tabIndex={0} className="parity-pre ph-no-capture">
              <Text value={detailLoad.data.evidence} />
            </pre>
          </>
        )}
      </div>
    </details>
  );
}

type InsightAction = 'acknowledge' | 'dismiss' | 'reopen' | 'promote';

function BehavioralInsightCard({
  insight,
  headingLevel = 4,
  canTriage,
  showActions = true,
  matchBadge,
  onUpdated,
}: {
  insight: BehavioralInsightViewClient;
  headingLevel?: 3 | 4;
  canTriage: boolean;
  showActions?: boolean;
  matchBadge?: string;
  onUpdated?: () => void;
}): ReactNode {
  const { api, analytics } = useApp();
  const [busy, setBusy] = useState<InsightAction | null>(null);
  const [error, setError] = useState<{ code: string; capability: string } | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [promotedCaseId, setPromotedCaseId] = useState<string | null>(null);

  const residual = autoencoderResidualDisplay(insight.autoencoder_error);
  const linkedCaseId = promotedCaseId ?? insight.case_id;
  const Heading = headingLevel === 3 ? 'h3' : 'h4';

  async function review(nextStatus: 'open' | 'acknowledged' | 'dismissed', kind: InsightAction) {
    if (busy !== null) return;
    setBusy(kind);
    setError(null);
    setStatusMessage(null);
    try {
      const updated = await api.call(
        'behavior.insight_review',
        { id: insight.id, status: nextStatus },
        behaviorInsightReviewClientSchema
      );
      setStatusMessage(`Insight marked ${insightStatusLabel(updated.status).toLowerCase()}.`);
      onUpdated?.();
    } catch (caught) {
      setError({ code: errorCodeOf(caught), capability: 'behavior.insight_review' });
    } finally {
      setBusy(null);
    }
  }

  async function promote() {
    if (busy !== null) return;
    setBusy('promote');
    setError(null);
    setStatusMessage(null);
    try {
      const promoted = await api.call(
        'behavior.insight_promote',
        { id: insight.id },
        behaviorInsightPromoteClientSchema
      );
      setPromotedCaseId(promoted.case_id);
      setStatusMessage(`Promoted to case ${shortId(promoted.case_id)}.`);
      onUpdated?.();
    } catch (caught) {
      setError({ code: errorCodeOf(caught), capability: 'behavior.insight_promote' });
    } finally {
      setBusy(null);
    }
  }

  return (
    <li className="ph-no-capture min-w-0 space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 text-sm [overflow-wrap:anywhere]">
      <div className={bar + ' justify-between'}>
        <Heading className="min-w-0 text-sm font-semibold text-ink">
          <Text value={insight.title} />
        </Heading>
        <div className={bar}>
          <Mark value={insight.severity} />
          <StatusPill tone={insightStatusTone(insight.status)}>
            {insightStatusLabel(insight.status)}
          </StatusPill>
          <StatusPill tone={patternClassTone(insight.pattern_class)}>
            {patternClassLabel(insight.pattern_class)}
          </StatusPill>
          {matchBadge ? <StatusPill tone="neutral">{matchBadge}</StatusPill> : null}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
        <span className="min-w-0">
          {label(insight.subject_kind)}:{' '}
          <code className="font-mono text-ink">
            <Text value={insight.subject_id} />
          </code>
        </span>
        <span className="font-mono">Source: {insight.source}</span>
        <span>
          Seen <time dateTime={insight.first_seen_at}>{formatTime(insight.first_seen_at)}</time> to{' '}
          <time dateTime={insight.last_seen_at}>{formatTime(insight.last_seen_at)}</time>
        </span>
        <span className="font-mono">{insight.model_version}</span>
      </div>

      <p className="text-sm text-muted">
        <Text value={insight.summary} />
      </p>

      <div className="grid grid-cols-1 gap-3 rounded-[var(--radius-control)] border border-line bg-page p-3 md:grid-cols-2">
        <div className="min-w-0 space-y-2">
          <AnomalyScoreMeter score={insight.anomaly_score} />
          <div className={bar}>
            <StatusPill tone="neutral">
              Confidence {formatConfidencePct(insight.ml_confidence)}
            </StatusPill>
            <StatusPill tone={residual.tone} dot={residual.dot}>
              {residual.label} (MSE {formatMetricValue(insight.autoencoder_error, 3)})
            </StatusPill>
          </div>
          <div className={bar + ' text-xs'}>
            <StatusPill tone={insight.markov_surprise >= 0.5 ? 'warn' : 'neutral'}>
              Markov surprise {formatConfidencePct(insight.markov_surprise)}
            </StatusPill>
            <StatusPill tone={insight.beaconing_score >= 0.5 ? 'warn' : 'neutral'}>
              Beaconing {formatConfidencePct(insight.beaconing_score)}
            </StatusPill>
          </div>
        </div>

        <div className="min-w-0 space-y-1.5">
          <p className="tag-type text-muted">Top feature attributions</p>
          <AttributionBars attributions={insight.feature_attributions} />
        </div>
      </div>

      {insight.kill_chain_stages.length > 0 || insight.mitre_techniques.length > 0 ? (
        <div className="flex flex-col gap-2 text-xs">
          {insight.kill_chain_stages.length > 0 ? (
            <div className={bar}>
              <span className="tag-type text-muted">Kill chain</span>
              <span className="flex flex-wrap items-center gap-1">
                {insight.kill_chain_stages.map((stage, index) => (
                  <span key={`${stage}-${index}`} className="inline-flex items-center gap-1">
                    {index > 0 ? (
                      <span className="path-arrow" aria-hidden="true">
                        -&gt;
                      </span>
                    ) : null}
                    <span className="rounded-[var(--radius-sm)] border border-line bg-page px-1.5 py-0.5 font-mono text-ink">
                      {formatKillChainStage(stage)}
                    </span>
                  </span>
                ))}
              </span>
            </div>
          ) : null}
          {insight.mitre_techniques.length > 0 ? (
            <div className={bar}>
              <span className="tag-type text-muted">MITRE ATT&amp;CK</span>
              {insight.mitre_techniques.map((tech) => (
                <span
                  key={tech}
                  className="rounded-[var(--radius-sm)] border border-line bg-page px-1.5 py-0.5 font-mono text-ink"
                >
                  {tech}
                </span>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}

      {insight.review_note ? (
        <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs">
          <p className="font-medium text-muted">
            Review note
            {insight.reviewed_at ? ` (${formatTime(insight.reviewed_at)})` : ''}
          </p>
          <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
            <Text value={insight.review_note} />
          </p>
        </div>
      ) : null}

      {linkedCaseId ? (
        <div className={bar + ' text-xs'}>
          <StatusPill tone="signal">Linked case</StatusPill>
          <Link
            to={`/cases/${linkedCaseId}`}
            className={actionLink + ' inline-flex items-center gap-1'}
          >
            Open case {shortId(linkedCaseId)}
            <ArrowUpRight size={14} aria-hidden="true" />
          </Link>
        </div>
      ) : null}

      <InsightEvidenceDisclosure insightId={insight.id} />

      {showActions ? (
        canTriage ? (
          <div className="space-y-2 border-t border-line pt-2.5">
            <div className={bar}>
              {insight.status !== 'acknowledged' && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'acknowledge'}
                  busyLabel="Acknowledging..."
                  disabled={busy !== null}
                  onClick={() => void review('acknowledged', 'acknowledge')}
                >
                  Acknowledge
                </Button>
              ) : null}
              {insight.status !== 'dismissed' && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'dismiss'}
                  busyLabel="Dismissing..."
                  disabled={busy !== null}
                  onClick={() => void review('dismissed', 'dismiss')}
                >
                  Dismiss
                </Button>
              ) : null}
              {insight.status === 'acknowledged' || insight.status === 'dismissed' ? (
                <Button
                  variant="quiet"
                  busy={busy === 'reopen'}
                  busyLabel="Reopening..."
                  disabled={busy !== null}
                  onClick={() => void review('open', 'reopen')}
                >
                  Reopen
                </Button>
              ) : null}
              {linkedCaseId === null && insight.status !== 'promoted_to_case' ? (
                <Button
                  variant="secondary"
                  busy={busy === 'promote'}
                  busyLabel="Promoting..."
                  disabled={busy !== null}
                  onClick={() => void promote()}
                >
                  Promote to case
                </Button>
              ) : null}
            </div>
            {error ? (
              <ErrorNotice
                code={error.code}
                surface="form"
                capability={error.capability}
                analytics={analytics}
              />
            ) : statusMessage ? (
              <p role="status" className="text-xs text-success">
                {statusMessage}
              </p>
            ) : null}
          </div>
        ) : (
          <p className="border-t border-line pt-2 text-xs text-muted">
            View-only access. Triage permissions are required to review or promote insights.
          </p>
        )
      ) : null}
    </li>
  );
}

// ---------------------------------------------------------------------------
// 4. Detections Screen Panel: <BehavioralIntelligencePanel />
// ---------------------------------------------------------------------------

export interface BehavioralIntelligenceViewProps {
  modelInfo: BehaviorModelInfoClient | null;
  modelLoading: boolean;
  modelError: string | null;
  insights: BehaviorInsightsListClient | null;
  insightsLoading: boolean;
  insightsError: string | null;
  campaigns: readonly BehavioralCampaignViewClient[];
  campaignsLoading: boolean;
  campaignsError: string | null;
  role: string;
  statusFilter: string;
  patternFilter: string;
  analyzeWindow: BehavioralWindow;
  analyzing: boolean;
  analyzeError: string | null;
  analyzeMessage: string | null;
  onStatusFilterChange: (next: string) => void;
  onPatternFilterChange: (next: string) => void;
  onClearFilters: () => void;
  onAnalyzeWindowChange: (next: BehavioralWindow) => void;
  onRunAnalysis: () => void;
  onReload: () => void;
}

export function BehavioralIntelligenceView({
  modelInfo,
  modelLoading,
  modelError,
  insights,
  insightsLoading,
  insightsError,
  campaigns,
  campaignsLoading,
  campaignsError,
  role,
  statusFilter,
  patternFilter,
  analyzeWindow,
  analyzing,
  analyzeError,
  analyzeMessage,
  onStatusFilterChange,
  onPatternFilterChange,
  onClearFilters,
  onAnalyzeWindowChange,
  onRunAnalysis,
  onReload,
}: BehavioralIntelligenceViewProps): ReactNode {
  const { analytics } = useApp();
  const headingId = useId();
  const windowId = useId();
  const statusId = useId();
  const patternId = useId();

  const canAnalyze = canRunBehavioralAnalysis(role);
  const canTriage = canTriageBehavioralInsights(role);
  const notWired =
    isCapabilityNotWired(modelError) &&
    isCapabilityNotWired(insightsError) &&
    (campaignsError === null || isCapabilityNotWired(campaignsError));

  const activeCampaigns = campaigns.filter((c) => c.status === 'active').length;
  const hasFilters = statusFilter !== '' || patternFilter !== '';
  const items = insights?.items ?? [];

  return (
    <section
      aria-labelledby={headingId}
      className="parity-panel ph-no-capture min-w-0 [overflow-wrap:anywhere]"
    >
      <div className="parity-panel-head">
        <div className={bar}>
          <Gauge size={18} aria-hidden="true" />
          <h2 id={headingId} className="text-base font-semibold text-ink">
            Behavioral intelligence
          </h2>
          {modelInfo ? (
            <>
              <StatusPill tone="signal">Local deterministic ML ($0.00, zero egress)</StatusPill>
              <code className="font-mono text-xs text-muted">{modelInfo.model_version}</code>
            </>
          ) : modelLoading ? (
            <StatusPill tone="neutral">Loading model</StatusPill>
          ) : (
            <StatusPill tone="neutral">Not run</StatusPill>
          )}
        </div>

        {canAnalyze && !notWired ? (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0">
              <Field label="Analysis window" htmlFor={windowId}>
                <select
                  id={windowId}
                  className={INPUT}
                  value={analyzeWindow}
                  disabled={analyzing}
                  onChange={(event) => {
                    const next = BEHAVIORAL_WINDOWS.find((w) => w === event.target.value);
                    if (next) onAnalyzeWindowChange(next);
                  }}
                >
                  {BEHAVIORAL_WINDOWS.map((w) => (
                    <option key={w} value={w}>
                      {WINDOW_LABELS[w]} ({w})
                    </option>
                  ))}
                </select>
              </Field>
            </div>
            <Button
              variant="secondary"
              busy={analyzing}
              busyLabel="Analyzing..."
              onClick={onRunAnalysis}
            >
              <Play size={15} aria-hidden="true" />
              Analyze window
            </Button>
          </div>
        ) : null}
      </div>

      {!canAnalyze && !notWired ? (
        <p className="text-xs text-muted">
          Only administrators can trigger on-demand behavioral window analysis.
        </p>
      ) : null}

      {analyzeError ? (
        <ErrorNotice
          code={analyzeError}
          surface="form"
          capability="behavior.analyze"
          analytics={analytics}
        />
      ) : analyzeMessage ? (
        <p role="status" className="text-xs text-success">
          {analyzeMessage}
        </p>
      ) : null}

      {notWired ? (
        <div className="v2-callout" data-tone="neutral" role="status">
          <div className={bar}>
            <StatusPill tone="neutral">Not run</StatusPill>
            <span>
              Behavioral intelligence capabilities are not enabled on this API instance. Rule-based
              detections above remain active.
            </span>
          </div>
        </div>
      ) : (
        <>
          {modelInfo ? (
            <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs">
              <span className="tag-type text-muted">Model metrics</span>
              <StatusPill tone="neutral">
                Macro-F1 {formatMetricValue(modelInfo.metrics.macro_f1, 4)}
              </StatusPill>
              <StatusPill tone="neutral">
                ECE {formatMetricValue(modelInfo.metrics.calibration_ece, 5)}
              </StatusPill>
              <StatusPill tone="neutral">
                Benign FPR {formatConfidencePct(modelInfo.metrics.hard_negative_fpr)}
              </StatusPill>
              <StatusPill tone="neutral">
                OOD AUROC {formatMetricValue(modelInfo.metrics.ood_auroc, 4)}
              </StatusPill>
              <span className="font-mono text-muted">
                {modelInfo.feature_count} features / {modelInfo.pattern_classes.length} classes
              </span>
            </div>
          ) : modelError && !isCapabilityNotWired(modelError) ? (
            <ErrorNotice
              code={modelError}
              surface="page"
              capability="behavior.model_info"
              analytics={analytics}
            />
          ) : null}

          <KpiStrip
            label="Behavioral intelligence summary"
            items={[
              {
                term: 'Open insights',
                value: insights ? insights.open_count : '--',
                ...(insights && insights.open_count > 0 ? { tone: 'warn' as const } : {}),
              },
              {
                term: 'High / critical',
                value: insights ? insights.high_or_critical_count : '--',
                ...(insights && insights.high_or_critical_count > 0
                  ? { tone: 'stop' as const }
                  : {}),
              },
              {
                term: 'Active campaigns',
                value: activeCampaigns,
                ...(activeCampaigns > 0 ? { tone: 'stop' as const } : {}),
              },
              {
                term: 'Model latency',
                value: '< 1 ms local',
              },
            ]}
          />

          <div className="space-y-3">
            <div className="parity-panel-head">
              <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
                <ChartBar size={16} aria-hidden="true" />
                Behavioral insights ({insights ? insights.total : items.length})
              </h3>
            </div>

            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Insight status" htmlFor={statusId}>
                  <select
                    id={statusId}
                    className={INPUT}
                    value={statusFilter}
                    onChange={(event) => onStatusFilterChange(event.target.value)}
                  >
                    <option value="">All statuses</option>
                    {BEHAVIORAL_INSIGHT_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {insightStatusLabel(status)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Pattern class" htmlFor={patternId}>
                  <select
                    id={patternId}
                    className={INPUT}
                    value={patternFilter}
                    onChange={(event) => onPatternFilterChange(event.target.value)}
                  >
                    <option value="">All pattern classes</option>
                    {BEHAVIORAL_PATTERN_CLASSES.map((pattern) => (
                      <option key={pattern} value={pattern}>
                        {patternClassLabel(pattern)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              {hasFilters ? (
                <Button variant="quiet" onClick={onClearFilters}>
                  Clear filters
                </Button>
              ) : null}
            </div>

            {insightsError && !isCapabilityNotWired(insightsError) ? (
              <div className="space-y-2">
                <ErrorNotice
                  code={insightsError}
                  surface="page"
                  capability="behavior.insights_list"
                  analytics={analytics}
                />
                <Button variant="secondary" onClick={onReload}>
                  Retry insights
                </Button>
              </div>
            ) : insightsLoading && !insights ? (
              <p role="status" className="text-sm text-muted">
                Loading behavioral insights...
              </p>
            ) : items.length === 0 ? (
              <div className="v2-callout" data-tone="neutral" role="status">
                <div className={bar}>
                  <StatusPill tone="neutral">{hasFilters ? 'No matches' : 'Not run'}</StatusPill>
                  <span>
                    {hasFilters
                      ? 'No behavioral insights match these filters. Clear filters to view all insights.'
                      : 'No behavioral insights recorded yet. Run a window analysis or wait for the scheduled worker cycle.'}
                  </span>
                </div>
                {hasFilters ? (
                  <Button variant="quiet" onClick={onClearFilters}>
                    Clear filters
                  </Button>
                ) : null}
              </div>
            ) : (
              <ul className="space-y-3" aria-label="Behavioral insights">
                {items.map((insight) => (
                  <BehavioralInsightCard
                    key={insight.id}
                    insight={insight}
                    headingLevel={4}
                    canTriage={canTriage}
                    onUpdated={onReload}
                  />
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-3 border-t border-line pt-4">
            <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
              <UsersThree size={16} aria-hidden="true" />
              Coordinated campaigns ({campaigns.length})
            </h3>

            {campaignsError && !isCapabilityNotWired(campaignsError) ? (
              <ErrorNotice
                code={campaignsError}
                surface="page"
                capability="behavior.campaigns_list"
                analytics={analytics}
              />
            ) : campaignsLoading && campaigns.length === 0 ? (
              <p role="status" className="text-sm text-muted">
                Loading coordinated campaigns...
              </p>
            ) : campaigns.length === 0 ? (
              <p className="text-sm text-muted">No coordinated multi-actor campaigns detected.</p>
            ) : (
              <ul className="space-y-3" aria-label="Coordinated behavioral campaigns">
                {campaigns.map((campaign) => (
                  <li
                    key={campaign.id}
                    className="ph-no-capture min-w-0 space-y-2.5 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 text-sm [overflow-wrap:anywhere]"
                  >
                    <div className={bar + ' justify-between'}>
                      <h4 className="min-w-0 text-sm font-semibold text-ink">
                        <Text value={campaign.title} />
                      </h4>
                      <div className={bar}>
                        <Mark value={campaign.severity} />
                        <StatusPill tone={campaignStatusTone(campaign.status)}>
                          {campaignStatusLabel(campaign.status)}
                        </StatusPill>
                        <StatusPill tone={patternClassTone(campaign.pattern_class)}>
                          {patternClassLabel(campaign.pattern_class)}
                        </StatusPill>
                      </div>
                    </div>

                    <p className="text-sm text-muted">
                      <Text value={campaign.summary} />
                    </p>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                      <span className="font-mono">
                        Confidence {formatConfidencePct(campaign.confidence)}
                      </span>
                      <span className="font-mono">
                        {campaign.insight_count}{' '}
                        {campaign.insight_count === 1 ? 'insight' : 'insights'}
                      </span>
                      <span className="font-mono">Source: {campaign.source}</span>
                      <span>
                        <time dateTime={campaign.first_seen_at}>
                          {formatTime(campaign.first_seen_at)}
                        </time>{' '}
                        to{' '}
                        <time dateTime={campaign.last_seen_at}>
                          {formatTime(campaign.last_seen_at)}
                        </time>
                      </span>
                    </div>

                    {campaign.actor_keys.length > 0 ? (
                      <div className="space-y-1">
                        <p className="tag-type text-muted">
                          Involved actors ({campaign.actor_keys.length})
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {campaign.actor_keys.map((actor, index) => (
                            <span
                              key={`${campaign.id}-actor-${index}`}
                              className="rounded-[var(--radius-sm)] border border-line bg-page px-2 py-0.5 font-mono text-xs text-ink [overflow-wrap:anywhere]"
                            >
                              <Text value={actor} />
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    <div className="space-y-1 rounded-[var(--radius-control)] border border-line bg-page p-2.5">
                      <p className="tag-type text-muted">Shared indicators</p>
                      <StructuredUntrustedDetails
                        value={campaign.shared_indicators}
                        emptyText="No shared indicators recorded."
                      />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}
    </section>
  );
}

export function BehavioralIntelligencePanel({ revision = 0 }: { revision?: number }): ReactNode {
  const { api, account } = useApp();
  const [statusFilter, setStatusFilter] = useState('');
  const [patternFilter, setPatternFilter] = useState('');
  const [analyzeWindow, setAnalyzeWindow] = useState<BehavioralWindow>('24h');
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [analyzeMessage, setAnalyzeMessage] = useState<string | null>(null);

  const modelLoad = useLoad(
    () => api.call('behavior.model_info', {}, behaviorModelInfoClientSchema),
    `behavior-model-info:${revision}`
  );

  const insightsQuery = {
    limit: 50,
    ...(statusFilter ? { status: statusFilter } : {}),
    ...(patternFilter ? { pattern_class: patternFilter } : {}),
  };
  const insightsLoad = useLoad(
    () => api.call('behavior.insights_list', insightsQuery, behaviorInsightsListClientSchema),
    `behavior-insights:${revision}:${JSON.stringify(insightsQuery)}`
  );

  const campaignsLoad = useLoad(
    () => api.call('behavior.campaigns_list', { limit: 25 }, behaviorCampaignsListClientSchema),
    `behavior-campaigns:${revision}`
  );

  function reloadAll() {
    insightsLoad.reload();
    campaignsLoad.reload();
  }

  async function runAnalysis() {
    if (analyzing || !canRunBehavioralAnalysis(account.role)) return;
    setAnalyzing(true);
    setAnalyzeError(null);
    setAnalyzeMessage(null);
    try {
      const result = await api.call(
        'behavior.analyze',
        { window: analyzeWindow },
        behaviorAnalyzeResultClientSchema
      );
      setAnalyzeMessage(
        `Analyzed ${result.window} window: ${result.profiles_updated} ${result.profiles_updated === 1 ? 'profile' : 'profiles'} updated, ${result.insights_upserted} ${result.insights_upserted === 1 ? 'insight' : 'insights'}, ${result.campaigns_upserted} ${result.campaigns_upserted === 1 ? 'campaign' : 'campaigns'}.`
      );
      reloadAll();
    } catch (caught) {
      setAnalyzeError(errorCodeOf(caught));
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <BehavioralIntelligenceView
      modelInfo={modelLoad.data}
      modelLoading={modelLoad.loading}
      modelError={modelLoad.error}
      insights={insightsLoad.data}
      insightsLoading={insightsLoad.loading}
      insightsError={insightsLoad.error}
      campaigns={campaignsLoad.data?.items ?? []}
      campaignsLoading={campaignsLoad.loading}
      campaignsError={campaignsLoad.error}
      role={account.role}
      statusFilter={statusFilter}
      patternFilter={patternFilter}
      analyzeWindow={analyzeWindow}
      analyzing={analyzing}
      analyzeError={analyzeError}
      analyzeMessage={analyzeMessage}
      onStatusFilterChange={setStatusFilter}
      onPatternFilterChange={setPatternFilter}
      onClearFilters={() => {
        setStatusFilter('');
        setPatternFilter('');
      }}
      onAnalyzeWindowChange={setAnalyzeWindow}
      onRunAnalysis={() => void runAnalysis()}
      onReload={reloadAll}
    />
  );
}

// ---------------------------------------------------------------------------
// 5. Case Detail Section: <CaseBehavioralSection />
// ---------------------------------------------------------------------------

export interface CaseBehavioralViewProps {
  caseId: string;
  insights: readonly BehavioralInsightViewClient[];
  loading: boolean;
  error: string | null;
  role: string;
  onReload: () => void;
}

export function CaseBehavioralView({
  caseId,
  insights,
  loading,
  error,
  role,
  onReload,
}: CaseBehavioralViewProps): ReactNode {
  const { analytics } = useApp();
  const canTriage = canTriageBehavioralInsights(role);

  if (error && isCapabilityNotWired(error)) {
    return (
      <div className="v2-callout ph-no-capture" data-tone="neutral" role="status">
        <div className={bar}>
          <StatusPill tone="neutral">Not run</StatusPill>
          <span>Behavioral intelligence analysis is not active on this server revision.</span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="ph-no-capture space-y-2">
        <ErrorNotice
          code={error}
          surface="page"
          capability="behavior.insights_list"
          analytics={analytics}
        />
        <Button variant="secondary" onClick={onReload}>
          Retry behavioral insights
        </Button>
      </div>
    );
  }

  if (loading && insights.length === 0) {
    return (
      <p role="status" className="text-sm text-muted">
        Loading behavioral insights...
      </p>
    );
  }

  if (insights.length === 0) {
    return (
      <div className="v2-callout ph-no-capture" data-tone="neutral">
        <div className={bar}>
          <StatusPill tone="neutral">Not run</StatusPill>
          <span>No behavioral insights are linked to this case or its subjects.</span>
        </div>
      </div>
    );
  }

  return (
    <ul className="ph-no-capture space-y-3" aria-label="Case behavioral insights">
      {insights.map((insight) => (
        <BehavioralInsightCard
          key={insight.id}
          insight={insight}
          headingLevel={3}
          canTriage={canTriage}
          matchBadge={insight.case_id === caseId ? 'Linked to case' : 'Subject match'}
          onUpdated={onReload}
        />
      ))}
    </ul>
  );
}

function isUntrustedTextValue(
  value: UntrustedText | readonly IdentityRef[]
): value is UntrustedText {
  return !Array.isArray(value);
}

export function CaseBehavioralSection({
  caseId,
  identityKeys,
  networkKeys,
}: {
  caseId: string;
  identityKeys: UntrustedText | readonly IdentityRef[];
  networkKeys: readonly string[];
}): ReactNode {
  const { api, account } = useApp();
  const parsedIdentities: readonly IdentityRef[] = isUntrustedTextValue(identityKeys)
    ? identitiesOfKeys(identityKeys)
    : identityKeys;

  const subjectQueries: readonly { subject_kind: BehavioralSubjectKind; subject_id: string }[] = [
    ...parsedIdentities
      .flatMap((identity) => {
        const subjectKind = mapIdentityKindToBehavioralSubject(identity.kind);
        return subjectKind ? [{ subject_kind: subjectKind, subject_id: identity.id }] : [];
      })
      .slice(0, 4),
    ...networkKeys
      .filter((net) => net.trim() !== '')
      .slice(0, 3)
      .map((net) => ({ subject_kind: 'network' as const, subject_id: net })),
  ];

  const loadKey = JSON.stringify({ caseId, subjectQueries });
  const loaded = useLoad(async () => {
    const direct = await api.call(
      'behavior.insights_list',
      { case_id: caseId, limit: 25 },
      behaviorInsightsListClientSchema
    );
    const subjectResults = await Promise.all(
      subjectQueries.map((query) =>
        api
          .call(
            'behavior.insights_list',
            { subject_kind: query.subject_kind, subject_id: query.subject_id, limit: 10 },
            behaviorInsightsListClientSchema
          )
          .catch(() => null)
      )
    );
    return dedupeBehavioralInsights([
      direct.items,
      ...subjectResults.map((res) => res?.items ?? []),
    ]);
  }, `case-behavior:${loadKey}`);

  return (
    <CaseBehavioralView
      caseId={caseId}
      insights={loaded.data ?? []}
      loading={loaded.loading}
      error={loaded.error}
      role={account.role}
      onReload={loaded.reload}
    />
  );
}

// ---------------------------------------------------------------------------
// 6. Identity Profile Card: <IdentityBehavioralCard />
// ---------------------------------------------------------------------------

export interface IdentityBehavioralViewProps {
  kind: IdentityKind;
  externalId: string;
  windowName: BehavioralWindow;
  data: BehaviorProfileGetClient | null;
  loading: boolean;
  error: string | null;
  role: string;
  onWindowChange: (next: BehavioralWindow) => void;
  onReload: () => void;
}

export function IdentityBehavioralView({
  kind,
  externalId,
  windowName,
  data,
  loading,
  error,
  role,
  onWindowChange,
  onReload,
}: IdentityBehavioralViewProps): ReactNode {
  const { analytics } = useApp();
  const headingId = useId();
  const windowId = useId();
  const subjectKind = mapIdentityKindToBehavioralSubject(kind);
  const canTriage = canTriageBehavioralInsights(role);

  if (subjectKind === null) {
    return (
      <section
        aria-labelledby={headingId}
        className="ph-no-capture min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm [overflow-wrap:anywhere] lg:col-span-2"
      >
        <div className={bar + ' justify-between'}>
          <h2 id={headingId} className="inline-flex items-center gap-2 font-semibold text-ink">
            <ShieldWarning size={17} aria-hidden="true" />
            Behavioral intelligence
          </h2>
          <StatusPill tone="neutral">Not applicable</StatusPill>
        </div>
        <p className="text-sm text-muted">
          Behavioral anomaly profiles are computed for individual actors (users, API keys, and share
          links), not organisation records.
        </p>
      </section>
    );
  }

  const profile = data?.profile ?? null;
  const recentInsights = data?.recent_insights ?? [];
  const residual = profile ? autoencoderResidualDisplay(profile.autoencoder_error) : null;
  const notWired = isCapabilityNotWired(error);

  return (
    <section
      aria-labelledby={headingId}
      className="ph-no-capture min-w-0 space-y-4 rounded-[var(--radius-control)] border border-line bg-surface p-4 text-sm [overflow-wrap:anywhere] lg:col-span-2"
    >
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className={bar}>
          <Gauge size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold text-ink">
            Behavioral intelligence
          </h2>
          {profile ? (
            <StatusPill tone={patternClassTone(profile.ml_pattern_class)}>
              {patternClassLabel(profile.ml_pattern_class)}
            </StatusPill>
          ) : loading ? (
            <StatusPill tone="neutral">Loading</StatusPill>
          ) : (
            <StatusPill tone="neutral">Not run</StatusPill>
          )}
        </div>
        <div className="min-w-0">
          <Field label="Profile window" htmlFor={windowId}>
            <select
              id={windowId}
              className={INPUT}
              value={windowName}
              onChange={(event) => {
                const next = BEHAVIORAL_WINDOWS.find((w) => w === event.target.value);
                if (next) onWindowChange(next);
              }}
            >
              {BEHAVIORAL_WINDOWS.map((w) => (
                <option key={w} value={w}>
                  {WINDOW_LABELS[w]} ({w})
                </option>
              ))}
            </select>
          </Field>
        </div>
      </div>

      {notWired ? (
        <div className="v2-callout" data-tone="neutral" role="status">
          <div className={bar}>
            <StatusPill tone="neutral">Not run</StatusPill>
            <span>Behavioral profile analysis is not enabled on this API instance.</span>
          </div>
        </div>
      ) : error ? (
        <div className="space-y-2">
          <ErrorNotice
            code={error}
            surface="page"
            capability="behavior.profile_get"
            analytics={analytics}
          />
          <Button variant="secondary" onClick={onReload}>
            Retry profile
          </Button>
        </div>
      ) : loading && !data ? (
        <p role="status" className="text-sm text-muted">
          Loading behavioral profile...
        </p>
      ) : !profile && recentInsights.length === 0 ? (
        <div className="v2-callout" data-tone="neutral">
          <div className={bar}>
            <StatusPill tone="neutral">Not run</StatusPill>
            <span>
              No behavioral profile has been computed for{' '}
              <code className="font-mono text-ink">
                <Text value={{ untrusted: true, text: externalId }} />
              </code>{' '}
              in the {windowName} window.
            </span>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {profile && residual ? (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              <div className="min-w-0 space-y-3 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5">
                <AnomalyScoreMeter score={profile.anomaly_score} />
                <div className={bar}>
                  <StatusPill tone="neutral">
                    Confidence {formatConfidencePct(profile.ml_confidence)}
                  </StatusPill>
                  <StatusPill tone={residual.tone} dot={residual.dot}>
                    {residual.label} (MSE {formatMetricValue(profile.autoencoder_error, 3)})
                  </StatusPill>
                </div>
                <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-muted">Subject</dt>
                    <dd className="font-mono text-ink [overflow-wrap:anywhere]">
                      <Text value={profile.subject_id} />
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Window events</dt>
                    <dd className="font-mono tabular-nums text-ink">
                      {profile.event_count} ({profile.window_name})
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Model version</dt>
                    <dd className="font-mono text-ink">{profile.model_version}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted">Computed</dt>
                    <dd className="text-ink">
                      <time dateTime={profile.computed_at}>{formatTime(profile.computed_at)}</time>
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5">
                <h3 className="tag-type text-muted">Top feature attributions</h3>
                <AttributionBars attributions={profile.top_attributions} />
              </div>

              <div className="min-w-0 space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3.5 md:col-span-2">
                <h3 className="tag-type text-muted">Baseline deviations</h3>
                <StructuredUntrustedDetails
                  value={profile.baseline_deviations}
                  emptyText="No baseline deviations recorded for this window."
                />
              </div>
            </div>
          ) : (
            <div className="v2-callout" data-tone="neutral">
              <div className={bar}>
                <StatusPill tone="neutral">Not run</StatusPill>
                <span>No {windowName} behavioral profile snapshot recorded yet.</span>
              </div>
            </div>
          )}

          {recentInsights.length > 0 ? (
            <div className="space-y-2.5">
              <h3 className="text-sm font-semibold text-ink">
                Recent behavioral insights ({recentInsights.length})
              </h3>
              <ul className="space-y-3" aria-label="Recent identity behavioral insights">
                {recentInsights.map((insight) => (
                  <BehavioralInsightCard
                    key={insight.id}
                    insight={insight}
                    headingLevel={4}
                    canTriage={canTriage}
                    onUpdated={onReload}
                  />
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}

export function IdentityBehavioralCard({
  kind,
  externalId,
}: {
  kind: IdentityKind;
  externalId: string;
}): ReactNode {
  const { api, account } = useApp();
  const [windowName, setWindowName] = useState<BehavioralWindow>('24h');
  const subjectKind = mapIdentityKindToBehavioralSubject(kind);

  const loaded = useLoad(
    async () => {
      if (subjectKind === null) return null;
      return api.call(
        'behavior.profile_get',
        { subject_kind: subjectKind, subject_id: externalId, window_name: windowName },
        behaviorProfileGetClientSchema
      );
    },
    `behavior-profile:${subjectKind ?? 'none'}:${externalId}:${windowName}`,
    { enabled: subjectKind !== null }
  );

  return (
    <IdentityBehavioralView
      kind={kind}
      externalId={externalId}
      windowName={windowName}
      data={loaded.data}
      loading={loaded.loading}
      error={loaded.error}
      role={account.role}
      onWindowChange={setWindowName}
      onReload={loaded.reload}
    />
  );
}
