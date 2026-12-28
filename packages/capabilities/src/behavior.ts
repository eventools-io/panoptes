// Behavioral Intelligence & Statistical Pattern capabilities.
//
// Runs 100% deterministically and locally ($0.00, zero network egress) using the
// bundled dual-head behavioral ML model (calibrated Residual MLP + benign-only
// Denoising Autoencoder) paired with Markov kill-chain, impossible-travel,
// beaconing cadence, robust MAD baseline, and cross-actor campaign analysis.
//
// Untrusted event and subject text is sanitized for storage constraints and wrapped
// with `untrusted(...)` / `untrustedJson(...)` before leaving any capability.

import { createHash } from 'node:crypto';
import {
  BEHAVIORAL_CAMPAIGN_STATUSES,
  BEHAVIORAL_INSIGHT_STATUSES,
  BEHAVIORAL_MODEL_VERSION,
  BEHAVIORAL_PATTERN_CLASSES,
  BEHAVIORAL_SUBJECT_KINDS,
  BEHAVIORAL_WINDOWS,
  PanoptesError,
  SEVERITIES,
  analyzeMarkovKillChain,
  correlateBehavioralCampaigns,
  deriveNetworkPrefix,
  detectBeaconingCadence,
  detectImpossibleTravel,
  extractBehavioralFeatures,
  getBehavioralModelMetadata,
  scoreBehavioralFeatures,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type ActorBehavioralSummary,
  type BehavioralBaselineStats,
  type BehavioralEventInput,
  type BehavioralFeatureAttribution,
  type BehavioralMlPrediction,
  type BehavioralPatternClass,
  type BehavioralSubjectKind,
  type BehavioralWindow,
  type Severity,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability, storedTextSchema, type HandlerCtx } from './define.js';
import {
  BASELINE_METRIC,
  BASELINE_WINDOW,
  enrichedBaselineSchema,
  type EnrichedBaseline,
} from './detect/baselines.js';

const WINDOW_MS: Readonly<Record<BehavioralWindow, number>> = {
  '24h': 24 * 3_600_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
  '90d': 90 * 86_400_000,
};

const ANALYSIS_EVENT_LIMIT = 50_000;
const INSIGHT_EVENT_IDS_MAX = 500;

const PATTERN_CLASS_LABELS: Readonly<Record<BehavioralPatternClass, string>> = {
  benign_routine: 'Routine activity',
  credential_stuffing_spray: 'Credential stuffing or spray',
  impossible_travel_hijack: 'Impossible travel session hijack',
  privilege_escalation_chain: 'Privilege escalation chain',
  data_exfiltration_staging: 'Data exfiltration staging',
  lateral_token_abuse: 'Lateral token abuse',
  persistence_backdoor_install: 'Persistence mechanism installation',
  defense_evasion_tamper: 'Defense evasion or control tampering',
  automated_scraping_beaconing: 'Automated scraping or beaconing',
  supply_chain_deploy_abuse: 'Supply chain or deployment abuse',
  webhook_replay_flood: 'Webhook replay flood',
  insider_slow_burn_drift: 'Insider slow-burn behavioral drift',
};

const PATTERN_CLASS_MITRE: Readonly<Record<BehavioralPatternClass, readonly string[]>> = {
  benign_routine: [],
  credential_stuffing_spray: ['T1110.003', 'T1110.004'],
  impossible_travel_hijack: ['T1078', 'T1539'],
  privilege_escalation_chain: ['T1098', 'T1078'],
  data_exfiltration_staging: ['T1530', 'T1567'],
  lateral_token_abuse: ['T1528', 'T1550'],
  persistence_backdoor_install: ['T1098.001', 'T1053.003'],
  defense_evasion_tamper: ['T1562', 'T1562.001'],
  automated_scraping_beaconing: ['T1119', 'T1071'],
  supply_chain_deploy_abuse: ['T1195.002'],
  webhook_replay_flood: ['T1498'],
  insider_slow_burn_drift: ['T1078', 'T1530'],
};

const HIGH_IMPACT_CLASSES = new Set<BehavioralPatternClass>([
  'defense_evasion_tamper',
  'privilege_escalation_chain',
  'data_exfiltration_staging',
  'persistence_backdoor_install',
  'supply_chain_deploy_abuse',
  'impossible_travel_hijack',
]);

const NUL = String.fromCharCode(0);

function trimmedNoteSchema() {
  return z
    .string()
    .trim()
    .min(1)
    .max(2000)
    .refine((text) => !text.includes(NUL) && text.isWellFormed(), {
      message: 'the text must not hold a NUL character or an unpaired surrogate',
    });
}

function round4(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.round(value * 10_000) / 10_000;
}

function stripControlChars(input: string, maxLen: number): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      out += ' ';
    } else {
      out += input[i] ?? '';
    }
  }
  let bounded = out.replace(/\s+/g, ' ').trim();
  if (bounded.length > maxLen) {
    bounded = bounded.slice(0, maxLen);
    const last = bounded.charCodeAt(bounded.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) bounded = bounded.slice(0, -1);
    bounded = bounded.trim();
  }
  return bounded;
}

function toAsciiClean(input: string, maxLen: number): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += input[i] ?? '';
    } else {
      out += ' ';
    }
  }
  return out.replace(/\s+/g, ' ').trim().slice(0, maxLen).trim();
}

export const featureAttributionViewSchema = z.object({
  feature: z.string(),
  value: z.number(),
  attribution: z.number(),
  direction: z.enum(['risk_up', 'risk_down', 'neutral']),
});
export type FeatureAttributionView = z.output<typeof featureAttributionViewSchema>;

export const behavioralInsightViewSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: untrustedTextSchema,
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int().min(0).max(100),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  markov_surprise: z.number(),
  beaconing_score: z.number(),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  feature_attributions: z.array(featureAttributionViewSchema),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  reviewed_at: z.date().nullable(),
  review_note: untrustedTextSchema.nullable(),
});
export type BehavioralInsightView = z.output<typeof behavioralInsightViewSchema>;

export const behavioralProfileViewSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: untrustedTextSchema,
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int().min(0).max(100),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  top_attributions: z.array(featureAttributionViewSchema),
  baseline_deviations: untrustedTextSchema,
  model_version: z.string(),
  event_count: z.int().min(0),
  computed_at: z.date(),
});
export type BehavioralProfileView = z.output<typeof behavioralProfileViewSchema>;

export const behavioralCampaignViewSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: untrustedTextSchema,
  summary: untrustedTextSchema,
  confidence: z.number(),
  shared_indicators: untrustedTextSchema,
  actor_keys: z.array(untrustedTextSchema),
  insight_count: z.int().min(0),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});
export type BehavioralCampaignView = z.output<typeof behavioralCampaignViewSchema>;

function mapMlAttributions(
  attributions: readonly BehavioralFeatureAttribution[],
  predictedClass: BehavioralPatternClass
): FeatureAttributionView[] {
  return attributions.map((item) => {
    const signedRisk = predictedClass === 'benign_routine' ? -item.attribution : item.attribution;
    const direction: 'risk_up' | 'risk_down' | 'neutral' =
      signedRisk > 0.01 ? 'risk_up' : signedRisk < -0.01 ? 'risk_down' : 'neutral';
    return {
      feature: item.feature,
      value: round4(item.value),
      attribution: round4(signedRisk),
      direction,
    };
  });
}

function normalizeStoredAttributions(raw: unknown): FeatureAttributionView[] {
  if (!Array.isArray(raw)) return [];
  const out: FeatureAttributionView[] = [];
  for (const entry of raw) {
    if (entry === null || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    const feature = typeof rec.feature === 'string' ? rec.feature : '';
    const value = typeof rec.value === 'number' && Number.isFinite(rec.value) ? rec.value : 0;
    const attribution =
      typeof rec.attribution === 'number' && Number.isFinite(rec.attribution) ? rec.attribution : 0;
    const rawDir = rec.direction;
    const direction: 'risk_up' | 'risk_down' | 'neutral' =
      rawDir === 'risk_up' || rawDir === 'elevated'
        ? 'risk_up'
        : rawDir === 'risk_down' || rawDir === 'suppressed'
          ? 'risk_down'
          : 'neutral';
    if (feature.length > 0) {
      out.push({ feature, value, attribution, direction });
    }
  }
  return out;
}

const rawInsightRowSchema = z.object({
  id: z.guid(),
  fingerprint: z.string(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
  anomaly_score: z.int(),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  markov_surprise: z.number(),
  beaconing_score: z.number(),
  kill_chain_stages: z.array(z.string()),
  mitre_techniques: z.array(z.string()),
  title: z.string(),
  summary: z.string(),
  feature_attributions: z.unknown(),
  case_id: z.guid().nullable(),
  campaign_id: z.guid().nullable(),
  model_version: z.string(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  reviewed_at: z.date().nullable(),
  review_note: z.string().nullable(),
});

const rawInsightDetailRowSchema = rawInsightRowSchema.extend({
  evidence: z.record(z.string(), z.unknown()),
  event_ids: z.array(z.string()),
});

const rawProfileRowSchema = z.object({
  id: z.guid(),
  source: z.string(),
  subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
  subject_id: z.string(),
  window_name: z.enum(BEHAVIORAL_WINDOWS),
  anomaly_score: z.int(),
  ml_pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  ml_confidence: z.number(),
  autoencoder_error: z.number(),
  top_attributions: z.unknown(),
  baseline_deviations: z.record(z.string(), z.unknown()),
  model_version: z.string(),
  event_count: z.int(),
  computed_at: z.date(),
});

const rawCampaignRowSchema = z.object({
  id: z.guid(),
  campaign_key: z.string(),
  source: z.string(),
  pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES),
  severity: z.enum(SEVERITIES),
  status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES),
  title: z.string(),
  summary: z.string(),
  confidence: z.number(),
  shared_indicators: z.record(z.string(), z.unknown()),
  actor_keys: z.array(z.string()),
  insight_count: z.int(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

function toInsightView(raw: unknown): BehavioralInsightView {
  const row = rawInsightRowSchema.parse(raw);
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    source: row.source,
    subject_kind: row.subject_kind,
    subject_id: untrusted(row.subject_id),
    pattern_class: row.pattern_class,
    severity: row.severity,
    status: row.status,
    anomaly_score: row.anomaly_score,
    ml_confidence: row.ml_confidence,
    autoencoder_error: row.autoencoder_error,
    markov_surprise: row.markov_surprise,
    beaconing_score: row.beaconing_score,
    kill_chain_stages: row.kill_chain_stages,
    mitre_techniques: row.mitre_techniques,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    feature_attributions: normalizeStoredAttributions(row.feature_attributions),
    case_id: row.case_id,
    campaign_id: row.campaign_id,
    model_version: row.model_version,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
    reviewed_at: row.reviewed_at,
    review_note: row.review_note === null ? null : untrusted(row.review_note),
  };
}

function toProfileView(raw: unknown): BehavioralProfileView {
  const row = rawProfileRowSchema.parse(raw);
  return {
    id: row.id,
    source: row.source,
    subject_kind: row.subject_kind,
    subject_id: untrusted(row.subject_id),
    window_name: row.window_name,
    anomaly_score: row.anomaly_score,
    ml_pattern_class: row.ml_pattern_class,
    ml_confidence: row.ml_confidence,
    autoencoder_error: row.autoencoder_error,
    top_attributions: normalizeStoredAttributions(row.top_attributions),
    baseline_deviations: untrustedJson(row.baseline_deviations),
    model_version: row.model_version,
    event_count: row.event_count,
    computed_at: row.computed_at,
  };
}

function toCampaignView(raw: unknown): BehavioralCampaignView {
  const row = rawCampaignRowSchema.parse(raw);
  return {
    id: row.id,
    campaign_key: row.campaign_key,
    source: row.source,
    pattern_class: row.pattern_class,
    severity: row.severity,
    status: row.status,
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    confidence: row.confidence,
    shared_indicators: untrustedJson(row.shared_indicators),
    actor_keys: row.actor_keys.map(untrusted),
    insight_count: row.insight_count,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
  };
}

function toBehavioralBaselineStats(stats: EnrichedBaseline): BehavioralBaselineStats {
  let hourlyCountsUtc: number[] | undefined;
  if (stats.hourly_counts) {
    hourlyCountsUtc = Array.from(
      { length: 24 },
      (_, hour) => stats.hourly_counts?.[String(hour)] ?? 0
    );
  }
  let medianDaily: number | undefined;
  let madDaily: number | undefined;
  if (stats.action_daily_median) {
    let sumMed = 0;
    let sumMadSq = 0;
    for (const [action, med] of Object.entries(stats.action_daily_median)) {
      if (Number.isFinite(med) && med > 0) {
        sumMed += med;
        const mad = stats.action_daily_mad?.[action] ?? 0;
        if (Number.isFinite(mad) && mad > 0) sumMadSq += mad * mad;
      }
    }
    if (sumMed > 0) {
      medianDaily = sumMed;
      madDaily = Math.sqrt(sumMadSq);
    }
  }
  return {
    active_days: stats.active_days,
    events: stats.events,
    enough_history: stats.enough_history,
    countries: stats.countries,
    network_numbers: stats.network_numbers,
    networks: stats.networks,
    usual_hours_utc: stats.usual_hours_utc,
    busiest_day: stats.busiest_day,
    ...(stats.known_networks !== undefined ? { known_networks: stats.known_networks } : {}),
    ...(stats.usual_user_agents !== undefined
      ? { usual_user_agents: stats.usual_user_agents }
      : {}),
    ...(hourlyCountsUtc !== undefined ? { hourly_counts_utc: hourlyCountsUtc } : {}),
    ...(medianDaily !== undefined
      ? {
          median_events_per_window: medianDaily,
          mad_events_per_window: madDaily ?? 0,
          baseline_window_hours: 24,
        }
      : {}),
  };
}

const rawEventRowSchema = z.object({
  id: z.string(),
  at: z.date(),
  source: z.string(),
  actor_kind: z.string(),
  actor_id: z.string().nullable(),
  target_kind: z.string().nullable(),
  target_id: z.string().nullable(),
  action: z.string(),
  outcome: z.string(),
  ip: z.string().nullable(),
  asn: z.number().nullable(),
  country: z.string().nullable(),
  user_agent: z.string().nullable(),
  address_lists: z.array(z.string()),
});
type RawEventRow = z.output<typeof rawEventRowSchema>;

function subjectForEvent(
  event: RawEventRow
): { subject_kind: BehavioralSubjectKind; subject_id: string } | null {
  if (
    event.actor_id !== null &&
    (event.actor_kind === 'user' ||
      event.actor_kind === 'admin' ||
      event.actor_kind === 'api_key' ||
      event.actor_kind === 'share_link')
  ) {
    const clean = stripControlChars(event.actor_id, 300);
    if (clean.length > 0) {
      return {
        subject_kind: event.actor_kind === 'admin' ? 'user' : event.actor_kind,
        subject_id: clean,
      };
    }
  }
  const network = deriveNetworkPrefix(event.ip);
  if (network !== null) {
    return { subject_kind: 'network', subject_id: network };
  }
  const rawTarget =
    event.target_kind && event.target_id
      ? `${event.target_kind}:${event.target_id}`
      : (event.target_id ?? event.target_kind);
  if (rawTarget) {
    const clean = stripControlChars(rawTarget, 300);
    if (clean.length > 0) return { subject_kind: 'target', subject_id: clean };
  }
  return null;
}

function medianNumber(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] ?? 0;
  return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

function deriveInsightSeverity(
  prediction: BehavioralMlPrediction,
  isTeamAdmin: boolean,
  killChainStageCount: number
): Severity {
  const score = prediction.anomaly_score;
  const highImpact = HIGH_IMPACT_CLASSES.has(prediction.predicted_class);
  if (
    score >= 85 ||
    (score >= 75 && (isTeamAdmin || highImpact || killChainStageCount >= 3)) ||
    (prediction.is_ood_anomaly && score >= 75)
  ) {
    return 'critical';
  }
  if (score >= 65 || (highImpact && prediction.confidence >= 0.75)) {
    return 'high';
  }
  if (score >= 45 || prediction.predicted_class !== 'benign_routine') {
    return 'medium';
  }
  if (score >= 25) return 'low';
  return 'info';
}

function insightFingerprint(
  source: string,
  subjectKind: BehavioralSubjectKind,
  subjectId: string,
  patternClass: BehavioralPatternClass,
  windowName: BehavioralWindow,
  lastSeenAt: Date
): string {
  const dayBucket = lastSeenAt.toISOString().slice(0, 10);
  const digest = createHash('sha256')
    .update(`${source}|${subjectKind}|${subjectId}|${patternClass}|${windowName}|${dayBucket}`)
    .digest('hex')
    .slice(0, 48);
  return `beh_${digest}`;
}

export interface BehavioralAnalysisCtx {
  db: Sql | TransactionSql;
  now: () => Date;
  signal?: AbortSignal;
  assertActive?: () => void;
}

export interface BehavioralAnalysisOptions {
  window?: BehavioralWindow;
  source?: string;
}

export interface BehavioralAnalysisResult {
  window: BehavioralWindow;
  profiles_updated: number;
  insights_upserted: number;
  campaigns_upserted: number;
  model_version: string;
}

/**
 * Runs deterministic local behavioral ML & statistical pattern analysis over recent
 * activity events, upserting `behavioral_profiles`, `behavioral_campaigns`, and
 * `behavioral_insights`. Executes 100% locally with zero network egress.
 */
export async function runBehavioralAnalysis(
  ctx: BehavioralAnalysisCtx,
  opts: BehavioralAnalysisOptions = {}
): Promise<BehavioralAnalysisResult> {
  ctx.signal?.throwIfAborted();
  ctx.assertActive?.();

  const windowName: BehavioralWindow = opts.window ?? '24h';
  const sourceFilter = opts.source !== undefined ? opts.source.trim() : undefined;
  const now = ctx.now();
  const windowMs = WINDOW_MS[windowName];
  const since = new Date(now.getTime() - windowMs);

  const execute = async (tx: TransactionSql): Promise<BehavioralAnalysisResult> => {
    await tx`select pg_advisory_xact_lock(hashtextextended('behavioral-analysis', 0))`;
    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();

    const rawRows = await tx`
      select id::text, at, source, actor_kind, actor_id, target_kind, target_id,
             action, outcome, host(ip) as ip, asn, country, user_agent, address_lists
      from (
        select id, at, source, actor_kind, actor_id, target_kind, target_id,
               action, outcome, ip, asn, country, user_agent, address_lists
        from events
        where at >= ${since} and at <= ${now}
          and action <> 'risk_score_crossed'
          ${sourceFilter ? tx`and source = ${sourceFilter}` : tx``}
        order by at desc, id desc
        limit ${ANALYSIS_EVENT_LIMIT}
      ) recent
      order by at asc, id asc`;

    if (rawRows.length === 0) {
      return {
        window: windowName,
        profiles_updated: 0,
        insights_upserted: 0,
        campaigns_upserted: 0,
        model_version: BEHAVIORAL_MODEL_VERSION,
      };
    }

    const parsedEvents = rawRows.map((row) => rawEventRowSchema.parse(row));

    interface SubjectGroup {
      source: string;
      subject_kind: BehavioralSubjectKind;
      subject_id: string;
      events: RawEventRow[];
      behavioralEvents: BehavioralEventInput[];
    }

    const groups = new Map<string, SubjectGroup>();
    const identitySubjectIds = new Set<string>();

    for (const ev of parsedEvents) {
      const cleanSource = stripControlChars(ev.source, 100);
      if (cleanSource.length === 0) continue;
      const subject = subjectForEvent(ev);
      if (subject === null) continue;
      const groupKey = `${cleanSource}\0${subject.subject_kind}\0${subject.subject_id}`;
      let group = groups.get(groupKey);
      if (!group) {
        group = {
          source: cleanSource,
          subject_kind: subject.subject_kind,
          subject_id: subject.subject_id,
          events: [],
          behavioralEvents: [],
        };
        groups.set(groupKey, group);
      }
      group.events.push(ev);
      group.behavioralEvents.push({
        id: ev.id,
        at: ev.at,
        source: cleanSource,
        action: ev.action,
        outcome: ev.outcome,
        actor_kind: ev.actor_kind,
        actor_id: ev.actor_id,
        target_kind: ev.target_kind,
        target_id: ev.target_id,
        ip: ev.ip,
        network: deriveNetworkPrefix(ev.ip),
        country: ev.country,
        asn: ev.asn,
        user_agent: ev.user_agent,
        address_lists: ev.address_lists,
      });
      if (
        subject.subject_kind === 'user' ||
        subject.subject_kind === 'api_key' ||
        subject.subject_kind === 'share_link'
      ) {
        identitySubjectIds.add(subject.subject_id);
      }
    }

    if (groups.size === 0) {
      return {
        window: windowName,
        profiles_updated: 0,
        insights_upserted: 0,
        campaigns_upserted: 0,
        model_version: BEHAVIORAL_MODEL_VERSION,
      };
    }

    const baselinesBySubject = new Map<string, BehavioralBaselineStats>();
    const teamAdminSet = new Set<string>();
    const idList = [...identitySubjectIds];

    if (idList.length > 0) {
      const baselineRows = await tx<{ subject_kind: string; subject_id: string; stats: unknown }[]>`
        select subject_kind, subject_id, stats
        from baselines
        where metric = ${BASELINE_METRIC} and window_name = ${BASELINE_WINDOW}
          and subject_id = any(${idList}::text[])`;
      for (const row of baselineRows) {
        const parsed = enrichedBaselineSchema.safeParse(row.stats);
        if (parsed.success) {
          baselinesBySubject.set(
            `${row.subject_kind}:${row.subject_id}`,
            toBehavioralBaselineStats(parsed.data)
          );
        }
      }

      const adminRows = await tx<{ kind: string; external_id: string }[]>`
        select kind, external_id
        from identities
        where team_admin = true and external_id = any(${idList}::text[])`;
      for (const row of adminRows) {
        teamAdminSet.add(`${row.kind}:${row.external_id}`);
      }
    }

    ctx.signal?.throwIfAborted();
    ctx.assertActive?.();

    // Compute peer-group median velocity per (source, subject_kind).
    const peerRatesByCohort = new Map<string, number[]>();
    const windowDurationHours = Math.max(0.01, Math.min(168, windowMs / 3_600_000));
    for (const group of groups.values()) {
      const cohortKey = `${group.source}\0${group.subject_kind}`;
      const list = peerRatesByCohort.get(cohortKey) ?? [];
      list.push(group.events.length / windowDurationHours);
      peerRatesByCohort.set(cohortKey, list);
    }
    const peerMedianByCohort = new Map<string, { median: number; count: number }>();
    for (const [cohortKey, rates] of peerRatesByCohort) {
      if (rates.length >= 2) {
        peerMedianByCohort.set(cohortKey, {
          median: medianNumber(rates),
          count: rates.length,
        });
      }
    }

    // Pass 1: Extract 36-feature vectors, run ML dual-head scorer + statistical sub-analyzers.
    interface EvaluatedGroup {
      groupKey: string;
      group: SubjectGroup;
      baseline: BehavioralBaselineStats | null;
      peer: { peer_median_events_per_hour: number; peer_count: number } | null;
      isTeamAdmin: boolean;
      extracted: ReturnType<typeof extractBehavioralFeatures>;
      prediction: BehavioralMlPrediction;
      markov: ReturnType<typeof analyzeMarkovKillChain>;
      impossibleTravel: ReturnType<typeof detectImpossibleTravel>;
      beaconing: ReturnType<typeof detectBeaconingCadence>;
    }

    const evaluated = new Map<string, EvaluatedGroup>();
    const campaignInputs: ActorBehavioralSummary[] = [];

    for (const [groupKey, group] of groups) {
      const subjectRef = `${group.subject_kind}:${group.subject_id}`;
      const baseline = baselinesBySubject.get(subjectRef) ?? null;
      const cohort = peerMedianByCohort.get(`${group.source}\0${group.subject_kind}`);
      const peer = cohort
        ? { peer_median_events_per_hour: cohort.median, peer_count: cohort.count }
        : null;
      const isTeamAdmin = teamAdminSet.has(subjectRef);

      const firstMs = group.events[0]?.at.getTime() ?? since.getTime();
      const lastMs = group.events.at(-1)?.at.getTime() ?? now.getTime();
      const extracted = extractBehavioralFeatures({
        source: group.source,
        subject_kind: group.subject_kind,
        subject_id: group.subject_id,
        window_name: windowName,
        window_start_ms: since.getTime(),
        window_end_ms: now.getTime(),
        events: group.behavioralEvents,
        baseline,
        peer,
        is_team_admin: isTeamAdmin,
      });
      const prediction = scoreBehavioralFeatures(extracted.vector);
      const markov = analyzeMarkovKillChain(group.behavioralEvents);
      const impossibleTravel = detectImpossibleTravel(group.behavioralEvents);
      const beaconing = detectBeaconingCadence(group.events.map((e) => e.at.getTime()));

      evaluated.set(groupKey, {
        groupKey,
        group,
        baseline,
        peer,
        isTeamAdmin,
        extracted,
        prediction,
        markov,
        impossibleTravel,
        beaconing,
      });

      const networks = [
        ...new Set(
          group.behavioralEvents
            .map((e) => e.network)
            .filter((n): n is string => typeof n === 'string' && n.length > 0)
        ),
      ];
      const asns = [
        ...new Set(
          group.events.map((e) => e.asn).filter((a): a is number => typeof a === 'number')
        ),
      ];
      const userAgents = [
        ...new Set(
          group.events
            .map((e) => e.user_agent?.trim())
            .filter((u): u is string => typeof u === 'string' && u.length > 0)
        ),
      ];
      const targets = [
        ...new Set(
          group.events
            .map((e) =>
              e.target_id ? (e.target_kind ? `${e.target_kind}:${e.target_id}` : e.target_id) : null
            )
            .filter((t): t is string => t !== null)
        ),
      ];
      const countries = [
        ...new Set(
          group.events
            .map((e) => e.country)
            .filter((c): c is string => typeof c === 'string' && c.length === 2)
        ),
      ];

      campaignInputs.push({
        source: group.source,
        subject_kind: group.subject_kind,
        subject_id: group.subject_id,
        anomaly_score: prediction.anomaly_score,
        pattern_class: prediction.predicted_class,
        first_seen_at: new Date(firstMs),
        last_seen_at: new Date(lastMs),
        networks,
        asns,
        user_agents: userAgents,
        targets,
        countries,
        event_count: group.events.length,
      });
    }

    // Correlate cross-actor campaigns within each source and upsert `behavioral_campaigns`.
    const campaigns = correlateBehavioralCampaigns(campaignInputs);
    const actorCampaignSignal = new Map<string, number>();
    const actorCampaignId = new Map<string, string>();
    let campaignsUpserted = 0;

    for (const camp of campaigns) {
      const cleanKey = stripControlChars(camp.campaign_key, 200);
      const cleanSource = stripControlChars(camp.source, 100);
      const cleanTitle = toAsciiClean(camp.title, 300) || 'Coordinated behavioral campaign';
      const cleanSummary = toAsciiClean(camp.summary, 4000) || cleanTitle;
      const [upserted] = await tx<{ id: string }[]>`
        insert into behavioral_campaigns (
          campaign_key, source, pattern_class, severity, status, title, summary,
          confidence, shared_indicators, actor_keys, insight_count,
          first_seen_at, last_seen_at, updated_at
        )
        values (
          ${cleanKey}, ${cleanSource}, ${camp.pattern_class}, ${camp.severity}, 'active',
          ${cleanTitle}, ${cleanSummary}, ${camp.confidence},
          ${tx.json({
            networks: [...camp.shared_indicators.networks],
            asn_user_agents: [...camp.shared_indicators.asn_user_agents],
            targets: [...camp.shared_indicators.targets],
            countries: [...camp.shared_indicators.countries],
          })},
          ${[...camp.actor_keys]}::text[], ${camp.insight_count},
          ${camp.first_seen_at}, ${camp.last_seen_at}, ${now}
        )
        on conflict (campaign_key) do update set
          pattern_class = excluded.pattern_class,
          severity = excluded.severity,
          title = excluded.title,
          summary = excluded.summary,
          confidence = excluded.confidence,
          shared_indicators = excluded.shared_indicators,
          actor_keys = excluded.actor_keys,
          insight_count = excluded.insight_count,
          first_seen_at = least(behavioral_campaigns.first_seen_at, excluded.first_seen_at),
          last_seen_at = greatest(behavioral_campaigns.last_seen_at, excluded.last_seen_at),
          updated_at = excluded.updated_at
        returning id`;
      if (upserted) {
        campaignsUpserted += 1;
        for (const actorKey of camp.actor_keys) {
          const refKey = `${cleanSource}\0${actorKey}`;
          const signal = camp.per_actor_signal[actorKey] ?? 0;
          const prevSignal = actorCampaignSignal.get(refKey) ?? 0;
          if (signal >= prevSignal) {
            actorCampaignSignal.set(refKey, signal);
            actorCampaignId.set(refKey, upserted.id);
          }
        }
      }
    }

    // Pass 2: Re-score actors participating in a campaign, then upsert profiles and insights.
    let profilesUpdated = 0;
    let insightsUpserted = 0;

    for (const item of evaluated.values()) {
      ctx.signal?.throwIfAborted();
      ctx.assertActive?.();

      const { group } = item;
      const actorRef = `${group.source}\0${group.subject_kind}:${group.subject_id}`;
      const campaignSignal = actorCampaignSignal.get(actorRef) ?? 0;
      let { extracted, prediction } = item;

      if (campaignSignal > 0) {
        extracted = extractBehavioralFeatures({
          source: group.source,
          subject_kind: group.subject_kind,
          subject_id: group.subject_id,
          window_name: windowName,
          window_start_ms: since.getTime(),
          window_end_ms: now.getTime(),
          events: group.behavioralEvents,
          baseline: item.baseline,
          peer: item.peer,
          cross_actor: { shared_indicator_signal: campaignSignal },
          is_team_admin: item.isTeamAdmin,
        });
        prediction = scoreBehavioralFeatures(extracted.vector);
      }

      const mappedAttributions = mapMlAttributions(
        prediction.top_attributions,
        prediction.predicted_class
      );
      const featureVectorObj: Record<string, number> = { ...extracted.features };
      const baselineDeviationsObj = {
        ...extracted.baselineDeviations,
        novel_countries: [...extracted.baselineDeviations.novel_countries],
        novel_asns: [...extracted.baselineDeviations.novel_asns],
        novel_networks: [...extracted.baselineDeviations.novel_networks],
      };

      await tx`
        insert into behavioral_profiles (
          source, subject_kind, subject_id, window_name,
          anomaly_score, ml_pattern_class, ml_confidence, autoencoder_error,
          feature_vector, top_attributions, baseline_deviations,
          model_version, event_count, computed_at
        )
        values (
          ${group.source}, ${group.subject_kind}, ${group.subject_id}, ${windowName},
          ${prediction.anomaly_score}, ${prediction.predicted_class},
          ${round4(prediction.confidence)}, ${round4(prediction.autoencoder_error)},
          ${tx.json(featureVectorObj)}, ${tx.json(mappedAttributions)},
          ${tx.json(baselineDeviationsObj)}, ${prediction.model_version},
          ${group.events.length}, ${now}
        )
        on conflict (source, subject_kind, subject_id, window_name) do update set
          anomaly_score = excluded.anomaly_score,
          ml_pattern_class = excluded.ml_pattern_class,
          ml_confidence = excluded.ml_confidence,
          autoencoder_error = excluded.autoencoder_error,
          feature_vector = excluded.feature_vector,
          top_attributions = excluded.top_attributions,
          baseline_deviations = excluded.baseline_deviations,
          model_version = excluded.model_version,
          event_count = excluded.event_count,
          computed_at = excluded.computed_at`;
      profilesUpdated += 1;

      const isAnomalous =
        prediction.anomaly_score >= 45 ||
        (prediction.predicted_class !== 'benign_routine' && prediction.confidence >= 0.6);
      if (!isAnomalous) continue;

      const firstSeenAt = extracted.firstEventAt ?? group.events[0]?.at ?? now;
      const lastSeenAt = extracted.lastEventAt ?? group.events.at(-1)?.at ?? firstSeenAt;
      const orderedLastSeen =
        lastSeenAt.getTime() >= firstSeenAt.getTime() ? lastSeenAt : firstSeenAt;
      const fingerprint = insightFingerprint(
        group.source,
        group.subject_kind,
        group.subject_id,
        prediction.predicted_class,
        windowName,
        orderedLastSeen
      );
      const severity = deriveInsightSeverity(
        prediction,
        item.isTeamAdmin,
        item.markov.matchedStageCount
      );
      const mitreTechniques = [
        ...new Set([
          ...item.markov.mitreTechniques,
          ...PATTERN_CLASS_MITRE[prediction.predicted_class],
        ]),
      ].sort();
      const killChainStages = [...item.markov.matchedStages];

      const classLabel = PATTERN_CLASS_LABELS[prediction.predicted_class];
      const title =
        stripControlChars(
          `${classLabel} detected for ${group.subject_kind} ${group.subject_id}`,
          300
        ) || `${classLabel} detected`;

      const diagSummary = extracted.diagnostics.slice(0, 3).join(' ');
      const confidencePct = Math.round(prediction.confidence * 100);
      const oodNote = prediction.is_ood_anomaly
        ? ' Autoencoder OOD anomaly threshold exceeded.'
        : '';
      const rawSummary =
        `${classLabel} observed across ${group.events.length} events in ${group.source} ` +
        `(anomaly score ${prediction.anomaly_score}/100, ML confidence ${confidencePct}%, ` +
        `autoencoder error ${round4(prediction.autoencoder_error)}).` +
        oodNote +
        (diagSummary.length > 0 ? ` ${diagSummary}` : '');
      const summary = toAsciiClean(rawSummary, 4000) || title;

      const evidencePayload = {
        window: windowName,
        event_count: group.events.length,
        model_version: prediction.model_version,
        is_ood_anomaly: prediction.is_ood_anomaly,
        classifier_anomaly_score: round4(prediction.classifier_anomaly_score),
        autoencoder_anomaly_score: round4(prediction.autoencoder_anomaly_score),
        baseline_deviations: baselineDeviationsObj,
        diagnostics: [...extracted.diagnostics].slice(0, 10),
        impossible_travel: {
          score: item.impossibleTravel.score,
          max_speed_kmh: item.impossibleTravel.maxSpeedKmh,
          vpn_mitigated: item.impossibleTravel.vpnMitigated,
          summary: item.impossibleTravel.summary,
        },
        beaconing: {
          is_beaconing: item.beaconing.isBeaconing,
          regularity: item.beaconing.beaconingRegularity,
          inter_arrival_cv: item.beaconing.interArrivalCv,
          dominant_period_ms: item.beaconing.dominantPeriodMs,
          summary: item.beaconing.summary,
        },
        markov: {
          surprise: item.markov.markovTransitionSurprise,
          kill_chain_depth: item.markov.killChainDepth,
          surprising_transitions: item.markov.surprisingTransitions.slice(0, 5).map((t) => ({
            from_action: t.fromAction,
            to_action: t.toAction,
            surprise: t.surprise,
          })),
        },
      };

      const eventIds = group.events.slice(0, INSIGHT_EVENT_IDS_MAX).map((e) => e.id);
      const campaignId = actorCampaignId.get(actorRef) ?? null;

      await tx`
        insert into behavioral_insights (
          fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
          anomaly_score, ml_confidence, autoencoder_error, markov_surprise, beaconing_score,
          kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
          evidence, event_ids, model_version, campaign_id,
          first_seen_at, last_seen_at, created_at, updated_at
        )
        values (
          ${fingerprint}, ${group.source}, ${group.subject_kind}, ${group.subject_id},
          ${prediction.predicted_class}, ${severity}, 'open',
          ${prediction.anomaly_score}, ${round4(prediction.confidence)},
          ${round4(prediction.autoencoder_error)}, ${round4(item.markov.markovTransitionSurprise)},
          ${round4(item.beaconing.beaconingRegularity)},
          ${killChainStages}::text[], ${mitreTechniques}::text[],
          ${title}, ${summary}, ${tx.json(mappedAttributions)},
          ${tx.json(evidencePayload)}, ${eventIds}::bigint[],
          ${prediction.model_version}, ${campaignId},
          ${firstSeenAt}, ${orderedLastSeen}, ${now}, ${now}
        )
        on conflict (fingerprint) do update set
          severity = excluded.severity,
          anomaly_score = greatest(behavioral_insights.anomaly_score, excluded.anomaly_score),
          ml_confidence = excluded.ml_confidence,
          autoencoder_error = excluded.autoencoder_error,
          markov_surprise = excluded.markov_surprise,
          beaconing_score = excluded.beaconing_score,
          kill_chain_stages = excluded.kill_chain_stages,
          mitre_techniques = excluded.mitre_techniques,
          title = excluded.title,
          summary = excluded.summary,
          feature_attributions = excluded.feature_attributions,
          evidence = excluded.evidence,
          event_ids = excluded.event_ids,
          model_version = excluded.model_version,
          campaign_id = coalesce(excluded.campaign_id, behavioral_insights.campaign_id),
          first_seen_at = least(behavioral_insights.first_seen_at, excluded.first_seen_at),
          last_seen_at = greatest(behavioral_insights.last_seen_at, excluded.last_seen_at),
          updated_at = excluded.updated_at`;
      insightsUpserted += 1;
    }

    return {
      window: windowName,
      profiles_updated: profilesUpdated,
      insights_upserted: insightsUpserted,
      campaigns_upserted: campaignsUpserted,
      model_version: BEHAVIORAL_MODEL_VERSION,
    };
  };

  if ('savepoint' in ctx.db) {
    return execute(ctx.db);
  }
  return ctx.db.begin(execute);
}

async function resolveReviewerAccountId(ctx: HandlerCtx): Promise<string | null> {
  if (ctx.actor.kind === 'account') return ctx.actor.id;
  if (ctx.actor.kind === 'token') {
    const [row] = await ctx.db<{ id: string }[]>`
      select id from accounts where id = ${ctx.actor.ownerAccountId} limit 1`;
    return row?.id ?? null;
  }
  return null;
}

export const behaviorModelInfo = defineCapability({
  name: 'behavior.model_info',
  title: 'Inspect behavioral ML model metadata',
  description:
    'Returns version, SHA-256 weight digest, feature count, pattern classes, local deterministic zero-egress execution status, and held-out evaluation metrics for the bundled behavioral intelligence model.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({}),
  output: z.object({
    model_version: z.string(),
    weights_sha256: z.string(),
    feature_count: z.int(),
    pattern_classes: z.array(z.string()),
    inference_mode: z.literal('deterministic_local_zero_egress'),
    cost_micros: z.literal(0),
    metrics: z.object({
      macro_f1: z.number(),
      calibration_ece: z.number(),
      hard_negative_fpr: z.number(),
      ood_auroc: z.number(),
    }),
  }),
  handler() {
    const meta = getBehavioralModelMetadata();
    return Promise.resolve({
      model_version: meta.model_version,
      weights_sha256: meta.weights_sha256,
      feature_count: meta.feature_count,
      pattern_classes: [...BEHAVIORAL_PATTERN_CLASSES],
      inference_mode: 'deterministic_local_zero_egress' as const,
      cost_micros: 0 as const,
      metrics: {
        macro_f1: meta.evaluation_summary.test_macro_f1,
        calibration_ece: meta.evaluation_summary.test_ece_calibrated,
        hard_negative_fpr: meta.evaluation_summary.hard_negative_fpr,
        ood_auroc: meta.evaluation_summary.ood_composite_auroc,
      },
    });
  },
});

export const behaviorAnalyze = defineCapability({
  name: 'behavior.analyze',
  title: 'Run behavioral intelligence analysis',
  description:
    'Evaluates recent stored activity events across subjects with the local behavioral ML model, baseline statistics, Markov kill-chain analysis, impossible-travel scoring, beaconing cadence analysis, and multi-actor campaign correlation, updating profiles, campaigns, and anomaly insights.',
  scope: 'run',
  write: true,
  mcp: false,
  input: z.strictObject({
    window: z.enum(BEHAVIORAL_WINDOWS).default('24h'),
    source: storedTextSchema(1, 100).optional(),
  }),
  output: z.object({
    window: z.enum(BEHAVIORAL_WINDOWS),
    profiles_updated: z.int().min(0),
    insights_upserted: z.int().min(0),
    campaigns_upserted: z.int().min(0),
    model_version: z.string(),
  }),
  handler(ctx, input) {
    return runBehavioralAnalysis(ctx, {
      window: input.window,
      ...(input.source !== undefined ? { source: input.source } : {}),
    });
  },
});

export const behaviorInsightsList = defineCapability({
  name: 'behavior.insights_list',
  title: 'List behavioral insights',
  description:
    'Lists stored behavioral ML and statistical anomaly insights ordered by anomaly score and recency, with filters for status, pattern class, severity, subject, linked case, and minimum score.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    status: z.enum(BEHAVIORAL_INSIGHT_STATUSES).optional(),
    pattern_class: z.enum(BEHAVIORAL_PATTERN_CLASSES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS).optional(),
    subject_id: storedTextSchema(1, 300).optional(),
    case_id: z.guid().optional(),
    min_score: z.int().min(0).max(100).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(behavioralInsightViewSchema),
    total: z.int().min(0),
    open_count: z.int().min(0),
    high_or_critical_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error, markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             reviewed_at, review_note
      from behavioral_insights
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.pattern_class === undefined ? db`` : db`and pattern_class = ${input.pattern_class}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}
      order by anomaly_score desc, last_seen_at desc, id desc
      limit ${input.limit}`;

    const [filteredTotal] = await db<{ total: number }[]>`
      select count(*)::int as total
      from behavioral_insights
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.pattern_class === undefined ? db`` : db`and pattern_class = ${input.pattern_class}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}`;

    const [summaryCounts] = await db<{ open_count: number; high_or_critical_count: number }[]>`
      select
        count(*) filter (where status = 'open')::int as open_count,
        count(*) filter (where status = 'open' and severity in ('high', 'critical'))::int as high_or_critical_count
      from behavioral_insights
      where true
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.case_id === undefined ? db`` : db`and case_id = ${input.case_id}`}`;

    return {
      items: rows.map(toInsightView),
      total: filteredTotal?.total ?? 0,
      open_count: summaryCounts?.open_count ?? 0,
      high_or_critical_count: summaryCounts?.high_or_critical_count ?? 0,
    };
  },
});

export const behaviorInsightGet = defineCapability({
  name: 'behavior.insight_get',
  title: 'Get a behavioral insight',
  description:
    'Returns one behavioral insight with its full structured evidence payload, feature attributions, kill-chain stages, MITRE ATT&CK techniques, and referenced event identifiers.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({ id: z.guid() }),
  output: behavioralInsightViewSchema.extend({
    evidence: untrustedTextSchema,
    event_ids: z.array(z.string()),
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error, markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             evidence, event_ids::text[] as event_ids, case_id, campaign_id, model_version,
             first_seen_at, last_seen_at, reviewed_at, review_note
      from behavioral_insights
      where id = ${input.id}`;
    if (!row) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    const parsed = rawInsightDetailRowSchema.parse(row);
    return {
      ...toInsightView(parsed),
      evidence: untrustedJson(parsed.evidence),
      event_ids: parsed.event_ids,
    };
  },
});

export const behaviorInsightReview = defineCapability({
  name: 'behavior.insight_review',
  title: 'Review a behavioral insight',
  description:
    'Updates the triage status of a behavioral insight to open, acknowledged, or dismissed, recording an optional operator review note and timestamp.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    status: z.enum(['open', 'acknowledged', 'dismissed']),
    note: trimmedNoteSchema().optional(),
  }),
  output: z.object({
    id: z.guid(),
    status: z.enum(BEHAVIORAL_INSIGHT_STATUSES),
    reviewed_at: z.date(),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const [existing] = await db<{ id: string; status: string }[]>`
      select id, status from behavioral_insights where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    if (existing.status === 'promoted_to_case') {
      throw new PanoptesError('conflict', 'this behavioral insight has already been promoted');
    }
    const reviewerId = await resolveReviewerAccountId(ctx);
    const [updated] = await db<
      {
        id: string;
        status: (typeof BEHAVIORAL_INSIGHT_STATUSES)[number];
        reviewed_at: Date;
      }[]
    >`
      update behavioral_insights
      set status = ${input.status},
          reviewed_by_account_id = ${reviewerId},
          reviewed_at = ${now},
          review_note = ${input.note === undefined ? db`review_note` : db`${input.note}`},
          updated_at = ${now}
      where id = ${input.id}
      returning id, status, reviewed_at`;
    if (!updated) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    return updated;
  },
});

export const behaviorInsightPromote = defineCapability({
  name: 'behavior.insight_promote',
  title: 'Promote behavioral insight to case',
  description:
    'Creates a Panoptes investigation case from a behavioral insight, attaches an initial case note citing the ML pattern class, anomaly score, top attributions, and MITRE techniques, and marks the insight as promoted.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    note: trimmedNoteSchema().optional(),
  }),
  output: z.object({
    insight_id: z.guid(),
    case_id: z.guid(),
    status: z.literal('promoted_to_case'),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();
    const [row] = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error, markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             reviewed_at, review_note
      from behavioral_insights
      where id = ${input.id}
      for update`;
    if (!row) throw new PanoptesError('not_found', 'no behavioral insight has this id');
    const insight = rawInsightRowSchema.parse(row);
    if (insight.case_id !== null || insight.status === 'promoted_to_case') {
      throw new PanoptesError(
        'conflict',
        'this behavioral insight has already been promoted to a case'
      );
    }

    const identityKeys =
      insight.subject_kind === 'user' ||
      insight.subject_kind === 'api_key' ||
      insight.subject_kind === 'share_link'
        ? [`${insight.subject_kind}:${insight.subject_id}`]
        : [];
    const networkKeys = insight.subject_kind === 'network' ? [insight.subject_id] : [];
    const caseTitle = stripControlChars(insight.title, 300) || 'Behavioral anomaly investigation';
    const writerId = actor.kind === 'system' ? null : actor.id;

    const [createdCase] = await db<{ id: string }[]>`
      insert into cases (
        title, severity, status, verdict, written_by_kind, written_by_id,
        identity_keys, network_keys, opened_at, last_alert_at, updated_at
      )
      values (
        ${caseTitle}, ${insight.severity}, 'open', 'undetermined',
        ${actor.kind}, ${writerId},
        ${identityKeys}::text[], ${networkKeys}::text[],
        ${now}, ${insight.last_seen_at}, ${now}
      )
      returning id`;
    if (!createdCase) throw new Error('the case was not written');
    const caseId = createdCase.id;

    const attributions = normalizeStoredAttributions(insight.feature_attributions);
    const noteLines = [
      `Promoted from behavioral insight ${insight.id} (source: ${insight.source}).`,
      `Pattern class: ${insight.pattern_class} | Anomaly score: ${insight.anomaly_score}/100 | ML confidence: ${Math.round(insight.ml_confidence * 100)}% | Autoencoder error: ${round4(insight.autoencoder_error)} | Model: ${insight.model_version}`,
    ];
    if (insight.kill_chain_stages.length > 0) {
      noteLines.push(`Kill-chain stages: ${insight.kill_chain_stages.join(' -> ')}`);
    }
    if (insight.mitre_techniques.length > 0) {
      noteLines.push(`MITRE ATT&CK techniques: ${insight.mitre_techniques.join(', ')}`);
    }
    if (attributions.length > 0) {
      const attrText = attributions
        .slice(0, 5)
        .map(
          (a) =>
            `${a.feature}=${a.value} (${a.direction}, ${a.attribution >= 0 ? '+' : ''}${a.attribution})`
        )
        .join('; ');
      noteLines.push(`Top feature attributions: ${attrText}`);
    }
    noteLines.push(`Summary: ${insight.summary}`);
    if (input.note !== undefined) {
      noteLines.push(`Operator note: ${input.note}`);
    }
    const noteBody = noteLines.join('\n').slice(0, 20_000);

    await db`
      insert into case_notes (case_id, author_kind, author_id, body, created_at)
      values (${caseId}, ${actor.kind}, ${writerId}, ${noteBody}, ${now})`;

    const reviewerId = await resolveReviewerAccountId(ctx);
    await db`
      update behavioral_insights
      set status = 'promoted_to_case',
          case_id = ${caseId},
          reviewed_by_account_id = ${reviewerId},
          reviewed_at = ${now},
          review_note = ${input.note === undefined ? db`review_note` : db`${input.note}`},
          updated_at = ${now}
      where id = ${insight.id}`;

    await db`
      insert into analysis_items (kind, subject_id, priority, created_at)
      values ('case', ${caseId}, ${SEVERITIES.indexOf(insight.severity)}, ${now})
      on conflict (kind, subject_id) where state in ('queued', 'claimed') do nothing`;

    return {
      insight_id: insight.id,
      case_id: caseId,
      status: 'promoted_to_case' as const,
    };
  },
});

export const behaviorProfilesList = defineCapability({
  name: 'behavior.profiles_list',
  title: 'List behavioral subject profiles',
  description:
    'Lists computed subject behavioral profiles ordered by anomaly score and computation time, with optional filters for window, subject kind, subject identifier, and minimum score.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({
    window_name: z.enum(BEHAVIORAL_WINDOWS).optional(),
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS).optional(),
    subject_id: storedTextSchema(1, 300).optional(),
    min_score: z.int().min(0).max(100).optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(behavioralProfileViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, source, subject_kind, subject_id, window_name, anomaly_score,
             ml_pattern_class, ml_confidence, autoencoder_error, top_attributions,
             baseline_deviations, model_version, event_count, computed_at
      from behavioral_profiles
      where true
        ${input.window_name === undefined ? db`` : db`and window_name = ${input.window_name}`}
        ${input.subject_kind === undefined ? db`` : db`and subject_kind = ${input.subject_kind}`}
        ${input.subject_id === undefined ? db`` : db`and subject_id = ${input.subject_id}`}
        ${input.min_score === undefined ? db`` : db`and anomaly_score >= ${input.min_score}`}
      order by anomaly_score desc, computed_at desc, id desc
      limit ${input.limit}`;
    return { items: rows.map(toProfileView) };
  },
});

export const behaviorProfileGet = defineCapability({
  name: 'behavior.profile_get',
  title: 'Get a subject behavioral profile',
  description:
    'Returns the latest behavioral ML profile for a subject and window along with recent behavioral insights associated with that subject.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    subject_kind: z.enum(BEHAVIORAL_SUBJECT_KINDS),
    subject_id: storedTextSchema(1, 300),
    window_name: z.enum(BEHAVIORAL_WINDOWS).default('24h'),
  }),
  output: z.object({
    profile: behavioralProfileViewSchema.nullable(),
    recent_insights: z.array(behavioralInsightViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [profileRow] = await db`
      select id, source, subject_kind, subject_id, window_name, anomaly_score,
             ml_pattern_class, ml_confidence, autoencoder_error, top_attributions,
             baseline_deviations, model_version, event_count, computed_at
      from behavioral_profiles
      where subject_kind = ${input.subject_kind}
        and subject_id = ${input.subject_id}
        and window_name = ${input.window_name}
      order by computed_at desc, anomaly_score desc, id desc
      limit 1`;
    const insightRows = await db`
      select id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
             anomaly_score, ml_confidence, autoencoder_error, markov_surprise, beaconing_score,
             kill_chain_stages, mitre_techniques, title, summary, feature_attributions,
             case_id, campaign_id, model_version, first_seen_at, last_seen_at,
             reviewed_at, review_note
      from behavioral_insights
      where subject_kind = ${input.subject_kind}
        and subject_id = ${input.subject_id}
      order by last_seen_at desc, anomaly_score desc, id desc
      limit 20`;
    return {
      profile: profileRow ? toProfileView(profileRow) : null,
      recent_insights: insightRows.map(toInsightView),
    };
  },
});

export const behaviorCampaignsList = defineCapability({
  name: 'behavior.campaigns_list',
  title: 'List behavioral campaigns',
  description:
    'Lists coordinated multi-actor behavioral anomaly campaigns correlated by shared infrastructure, fingerprints, or targets within a source.',
  scope: 'read',
  write: false,
  mcp: true,
  input: z.strictObject({
    status: z.enum(BEHAVIORAL_CAMPAIGN_STATUSES).optional(),
    limit: z.int().min(1).max(50).default(25),
  }),
  output: z.object({
    items: z.array(behavioralCampaignViewSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select id, campaign_key, source, pattern_class, severity, status, title, summary,
             confidence, shared_indicators, actor_keys, insight_count,
             first_seen_at, last_seen_at
      from behavioral_campaigns
      where true
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
      order by last_seen_at desc, confidence desc, id desc
      limit ${input.limit}`;
    return { items: rows.map(toCampaignView) };
  },
});

export const behaviorCapabilities = [
  behaviorModelInfo,
  behaviorAnalyze,
  behaviorInsightsList,
  behaviorInsightGet,
  behaviorInsightReview,
  behaviorInsightPromote,
  behaviorProfilesList,
  behaviorProfileGet,
  behaviorCampaignsList,
] as const;
