import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { BEHAVIORAL_PATTERN_CLASSES } from '@panoptes/core/behavioral-patterns';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext } from '../ui.js';
import {
  BehavioralIntelligenceView,
  CaseBehavioralView,
  IdentityBehavioralView,
  anomalyScoreTone,
  attributionBarWidths,
  autoencoderResidualDisplay,
  behaviorAnalyzeResultClientSchema,
  behaviorCampaignsListClientSchema,
  behaviorInsightPromoteClientSchema,
  behaviorInsightReviewClientSchema,
  behaviorInsightsListClientSchema,
  behaviorModelInfoClientSchema,
  behaviorProfileGetClientSchema,
  behavioralCampaignViewClientSchema,
  behavioralInsightDetailClientSchema,
  behavioralInsightViewClientSchema,
  behavioralProfileViewClientSchema,
  campaignStatusLabel,
  campaignStatusTone,
  canRunBehavioralAnalysis,
  canTriageBehavioralInsights,
  dedupeBehavioralInsights,
  formatConfidencePct,
  formatFeatureName,
  formatKillChainStage,
  formatMetricValue,
  insightStatusLabel,
  insightStatusTone,
  mapIdentityKindToBehavioralSubject,
  parseStructuredSummaryPairs,
  patternClassLabel,
  patternClassTone,
  type BehaviorInsightsListClient,
  type BehaviorModelInfoClient,
  type BehaviorProfileGetClient,
  type BehavioralCampaignViewClient,
  type BehavioralInsightViewClient,
} from './behavioral-intelligence-panel.js';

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
      node
    )
  );
}

const MODEL_INFO_FIXTURE: BehaviorModelInfoClient = {
  model_version: 'panoptes-behavioral-v1.0.0',
  weights_sha256: 'a'.repeat(64),
  feature_count: 36,
  pattern_classes: [...BEHAVIORAL_PATTERN_CLASSES],
  inference_mode: 'deterministic_local_zero_egress',
  cost_micros: 0,
  metrics: {
    macro_f1: 0.998,
    calibration_ece: 0.00043,
    hard_negative_fpr: 0.0006,
    ood_auroc: 1.0,
  },
};

const INSIGHT_OPEN_FIXTURE: BehavioralInsightViewClient = {
  id: '22222222-2222-4222-8222-222222222222',
  fingerprint: 'beh:user:alex@example.test:exfil',
  source: 'demo-app',
  subject_kind: 'user',
  subject_id: { untrusted: true, text: 'alex@example.test <script>xss()</script>' },
  pattern_class: 'data_exfiltration_staging',
  severity: 'critical',
  status: 'open',
  anomaly_score: 92,
  ml_confidence: 0.964,
  autoencoder_error: 0.712,
  markov_surprise: 0.84,
  beaconing_score: 0.62,
  kill_chain_stages: ['initial_access', 'privilege_escalation', 'exfiltration'],
  mitre_techniques: ['T1078', 'T1530'],
  title: { untrusted: true, text: 'Off-hours bulk export <img src=x onerror=alert(1)>' },
  summary: {
    untrusted: true,
    text: 'Actor exported 48 tables from a novel ASN after privilege change.',
  },
  feature_attributions: [
    { feature: 'exfil_action_ratio', value: 0.82, attribution: 0.64, direction: 'risk_up' },
    { feature: 'novel_asn_ratio', value: 1.0, attribution: 0.41, direction: 'risk_up' },
    { feature: 'off_hours_ratio', value: 0.95, attribution: 0.32, direction: 'risk_up' },
    { feature: 'markov_transition_surprise', value: 0.84, attribution: 0.25, direction: 'risk_up' },
    { feature: 'has_baseline_history', value: 1.0, attribution: -0.11, direction: 'risk_down' },
    { feature: 'event_count_log1p', value: 4.1, attribution: 0.05, direction: 'risk_up' },
  ],
  case_id: null,
  campaign_id: '33333333-3333-4333-8333-333333333333',
  model_version: 'panoptes-behavioral-v1.0.0',
  first_seen_at: '2026-12-28T01:00:00.000Z',
  last_seen_at: '2026-12-28T03:15:00.000Z',
  reviewed_at: null,
  review_note: null,
};

const INSIGHT_PROMOTED_FIXTURE: BehavioralInsightViewClient = {
  ...INSIGHT_OPEN_FIXTURE,
  id: '44444444-4444-4444-8444-444444444444',
  fingerprint: 'beh:api_key:ci-deploy-1:spray',
  subject_kind: 'api_key',
  subject_id: { untrusted: true, text: 'key-northwind-ci-01' },
  pattern_class: 'lateral_token_abuse',
  severity: 'high',
  status: 'promoted_to_case',
  anomaly_score: 74,
  autoencoder_error: 0.41,
  case_id: '55555555-5555-4555-8555-555555555555',
  title: { untrusted: true, text: 'API token reused across 5 unfamiliar networks' },
  reviewed_at: '2026-12-28T04:00:00.000Z',
  review_note: { untrusted: true, text: 'Escalated to incident response <b>urgent</b>' },
};

const INSIGHTS_LIST_FIXTURE: BehaviorInsightsListClient = {
  items: [INSIGHT_OPEN_FIXTURE, INSIGHT_PROMOTED_FIXTURE],
  total: 2,
  open_count: 1,
  high_or_critical_count: 2,
};

const CAMPAIGN_FIXTURE: BehavioralCampaignViewClient = {
  id: '33333333-3333-4333-8333-333333333333',
  campaign_key: 'camp:demo-app:credential_stuffing:198.51.100.0/24',
  source: 'demo-app',
  pattern_class: 'credential_stuffing_spray',
  severity: 'high',
  status: 'active',
  title: { untrusted: true, text: 'Coordinated spray from 198.51.100.0/24 <svg onload=x>' },
  summary: {
    untrusted: true,
    text: 'Multiple accounts targeted from one synthetic RFC 5737 subnet.',
  },
  confidence: 0.91,
  shared_indicators: {
    untrusted: true,
    text: JSON.stringify({
      networks: ['198.51.100.0/24'],
      user_agent: 'SyntheticBot/1.0 <script>bad()</script>',
    }),
  },
  actor_keys: [
    { untrusted: true, text: 'user:alex@example.test' },
    { untrusted: true, text: 'user:jordan@example.test <img src=x>' },
  ],
  insight_count: 3,
  first_seen_at: '2026-12-28T01:00:00.000Z',
  last_seen_at: '2026-12-28T03:00:00.000Z',
};

const PROFILE_FIXTURE: BehaviorProfileGetClient = {
  profile: {
    id: '66666666-6666-4666-8666-666666666666',
    source: 'demo-app',
    subject_kind: 'user',
    subject_id: { untrusted: true, text: 'alex@example.test' },
    window_name: '24h',
    anomaly_score: 88,
    ml_pattern_class: 'data_exfiltration_staging',
    ml_confidence: 0.945,
    autoencoder_error: 0.62,
    top_attributions: INSIGHT_OPEN_FIXTURE.feature_attributions.slice(0, 5),
    baseline_deviations: {
      untrusted: true,
      text: JSON.stringify({
        baseline_velocity_ratio: 6.4,
        novel_countries: ['ZZ'],
        note: '<script>escape_me()</script>',
      }),
    },
    model_version: 'panoptes-behavioral-v1.0.0',
    event_count: 142,
    computed_at: '2026-12-28T03:20:00.000Z',
  },
  recent_insights: [INSIGHT_OPEN_FIXTURE],
};

describe('behavioral intelligence Zod client schemas', () => {
  it('validates all behavior.* capability responses and rejects unwrapped untrusted fields', () => {
    expect(behaviorModelInfoClientSchema.safeParse(MODEL_INFO_FIXTURE).success).toBe(true);
    expect(
      behaviorModelInfoClientSchema.safeParse({ ...MODEL_INFO_FIXTURE, cost_micros: 10 }).success
    ).toBe(false);

    expect(
      behaviorAnalyzeResultClientSchema.safeParse({
        window: '24h',
        profiles_updated: 14,
        insights_upserted: 2,
        campaigns_upserted: 1,
        model_version: 'panoptes-behavioral-v1.0.0',
      }).success
    ).toBe(true);

    expect(behaviorInsightsListClientSchema.safeParse(INSIGHTS_LIST_FIXTURE).success).toBe(true);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        title: 'raw unwrapped title',
      }).success
    ).toBe(false);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        subject_id: 'raw unwrapped subject',
      }).success
    ).toBe(false);
    expect(
      behavioralInsightViewClientSchema.safeParse({
        ...INSIGHT_PROMOTED_FIXTURE,
        review_note: 'raw unwrapped note',
      }).success
    ).toBe(false);

    expect(
      behavioralInsightDetailClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        evidence: { untrusted: true, text: '{"events": 48}' },
        event_ids: ['101', '102'],
      }).success
    ).toBe(true);
    expect(
      behavioralInsightDetailClientSchema.safeParse({
        ...INSIGHT_OPEN_FIXTURE,
        evidence: 'raw unwrapped evidence',
        event_ids: ['101'],
      }).success
    ).toBe(false);

    expect(
      behaviorInsightReviewClientSchema.safeParse({
        id: INSIGHT_OPEN_FIXTURE.id,
        status: 'acknowledged',
        reviewed_at: '2026-12-28T04:00:00.000Z',
      }).success
    ).toBe(true);

    expect(
      behaviorInsightPromoteClientSchema.safeParse({
        insight_id: INSIGHT_OPEN_FIXTURE.id,
        case_id: '55555555-5555-4555-8555-555555555555',
        status: 'promoted_to_case',
      }).success
    ).toBe(true);

    expect(behaviorCampaignsListClientSchema.safeParse({ items: [CAMPAIGN_FIXTURE] }).success).toBe(
      true
    );
    expect(
      behavioralCampaignViewClientSchema.safeParse({
        ...CAMPAIGN_FIXTURE,
        actor_keys: ['raw unwrapped actor'],
      }).success
    ).toBe(false);
    expect(
      behavioralCampaignViewClientSchema.safeParse({
        ...CAMPAIGN_FIXTURE,
        shared_indicators: 'raw unwrapped indicators',
      }).success
    ).toBe(false);

    expect(behaviorProfileGetClientSchema.safeParse(PROFILE_FIXTURE).success).toBe(true);
    expect(
      behavioralProfileViewClientSchema.safeParse({
        ...PROFILE_FIXTURE.profile,
        baseline_deviations: 'raw unwrapped deviations',
      }).success
    ).toBe(false);
  });
});

describe('behavioral intelligence pure helpers and role gating', () => {
  it('maps all 12 pattern classes, statuses, anomaly scores, and OOD residuals cleanly', () => {
    for (const patternClass of BEHAVIORAL_PATTERN_CLASSES) {
      expect(patternClassLabel(patternClass).length).toBeGreaterThan(3);
      expect(patternClassTone(patternClass)).not.toBe('go');
    }
    expect(patternClassTone('benign_routine')).toBe('neutral');
    expect(patternClassTone('data_exfiltration_staging')).toBe('stop');
    expect(patternClassTone('credential_stuffing_spray')).toBe('warn');

    expect(insightStatusLabel('promoted_to_case')).toBe('Promoted to case');
    expect(insightStatusTone('open')).toBe('warn');
    expect(insightStatusTone('promoted_to_case')).toBe('signal');
    expect(insightStatusTone('dismissed')).toBe('neutral');

    expect(campaignStatusLabel('active')).toBe('Active');
    expect(campaignStatusTone('active')).toBe('stop');
    expect(campaignStatusTone('monitoring')).toBe('warn');
    expect(campaignStatusTone('resolved')).toBe('neutral');

    expect(anomalyScoreTone(92)).toBe('stop');
    expect(anomalyScoreTone(60)).toBe('warn');
    expect(anomalyScoreTone(25)).toBe('neutral');

    expect(autoencoderResidualDisplay(0.71)).toEqual({
      label: 'OOD anomaly',
      tone: 'stop',
      dot: true,
    });
    expect(autoencoderResidualDisplay(0.41)).toEqual({
      label: 'OOD anomaly (elevated)',
      tone: 'warn',
      dot: false,
    });
    expect(autoencoderResidualDisplay(0.12)).toEqual({
      label: 'In-distribution',
      tone: 'neutral',
      dot: false,
    });
  });

  it('formats percentages, feature names, kill-chain stages, and top-5 attribution bars', () => {
    expect(formatConfidencePct(0.964)).toBe('96.4%');
    expect(formatConfidencePct(1)).toBe('100%');
    expect(formatMetricValue(0.998, 4)).toBe('0.9980');
    expect(formatFeatureName('exfil_action_ratio')).toBe('Exfiltration action ratio');
    expect(formatKillChainStage('privilege_escalation')).toBe('Privilege escalation');

    const bars = attributionBarWidths(INSIGHT_OPEN_FIXTURE.feature_attributions);
    expect(bars).toHaveLength(5);
    expect(bars[0]?.widthPct).toBe(100);
    expect(bars[0]?.tone).toBe('stop');
    expect(bars[0]?.directionLabel).toBe('Risk up');
    expect(bars[0]?.signedText).toBe('+0.640');
    expect(bars[4]?.tone).toBe('go');
    expect(bars[4]?.directionLabel).toBe('Risk down');
    expect(bars[4]?.signedText).toBe('-0.110');
  });

  it('enforces identity kind mapping, role gating, deduplication, and structured summary parsing', () => {
    expect(mapIdentityKindToBehavioralSubject('user')).toBe('user');
    expect(mapIdentityKindToBehavioralSubject('api_key')).toBe('api_key');
    expect(mapIdentityKindToBehavioralSubject('share_link')).toBe('share_link');
    expect(mapIdentityKindToBehavioralSubject('organisation')).toBeNull();

    expect(canRunBehavioralAnalysis('admin')).toBe(true);
    expect(canRunBehavioralAnalysis('member')).toBe(false);
    expect(canRunBehavioralAnalysis('read')).toBe(false);

    expect(canTriageBehavioralInsights('admin')).toBe(true);
    expect(canTriageBehavioralInsights('member')).toBe(true);
    expect(canTriageBehavioralInsights('read')).toBe(false);
    expect(canTriageBehavioralInsights('viewer')).toBe(false);

    const merged = dedupeBehavioralInsights([
      [INSIGHT_PROMOTED_FIXTURE],
      [INSIGHT_OPEN_FIXTURE, INSIGHT_PROMOTED_FIXTURE],
    ]);
    expect(merged.map((item) => item.id)).toEqual([
      INSIGHT_OPEN_FIXTURE.id,
      INSIGHT_PROMOTED_FIXTURE.id,
    ]);

    const pairs = parseStructuredSummaryPairs(CAMPAIGN_FIXTURE.shared_indicators.text);
    expect(pairs).toEqual([
      { key: 'Networks', value: { untrusted: true, text: '198.51.100.0/24' } },
      {
        key: 'User agent',
        value: { untrusted: true, text: 'SyntheticBot/1.0 <script>bad()</script>' },
      },
    ]);
    expect(parseStructuredSummaryPairs('not-json')).toBeNull();
  });
});

describe('behavioral intelligence rendered views', () => {
  const basePanelProps = {
    modelInfo: MODEL_INFO_FIXTURE,
    modelLoading: false,
    modelError: null,
    insights: INSIGHTS_LIST_FIXTURE,
    insightsLoading: false,
    insightsError: null,
    campaigns: [CAMPAIGN_FIXTURE],
    campaignsLoading: false,
    campaignsError: null,
    statusFilter: '',
    patternFilter: '',
    analyzeWindow: '24h' as const,
    analyzing: false,
    analyzeError: null,
    analyzeMessage: null,
    onStatusFilterChange: vi.fn(),
    onPatternFilterChange: vi.fn(),
    onClearFilters: vi.fn(),
    onAnalyzeWindowChange: vi.fn(),
    onRunAnalysis: vi.fn(),
    onReload: vi.fn(),
  };

  it('renders populated BehavioralIntelligenceView with untrusted escaping, privacy class, and admin controls', () => {
    const html = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'admin' }),
      'admin'
    );

    expect(html).toContain('ph-no-capture');
    expect(html).toContain('panoptes-behavioral-v1.0.0');
    expect(html).toContain('Local deterministic ML ($0.00, zero egress)');
    expect(html).toContain('Macro-F1 0.9980');
    expect(html).toContain('ECE 0.00043');
    expect(html).toContain('OOD AUROC 1.0000');
    expect(html).toContain('&lt; 1 ms local');
    expect(html).toContain('Analyze window');
    expect(html).toContain('Acknowledge');
    expect(html).toContain('Dismiss');
    expect(html).toContain('Promote to case');
    expect(html).toContain('/cases/55555555-5555-4555-8555-555555555555');
    expect(html).toContain('OOD anomaly');
    expect(html).toContain('T1078');
    expect(html).toContain('T1530');
    expect(html).toContain('Initial access');
    expect(html).toContain('Privilege escalation');
    expect(html).toContain('Exfiltration');
    expect(html).toContain('Markov surprise 84%');
    expect(html).toContain('Beaconing 62%');

    // Never injects a competing primary CTA button onto /detections.
    expect(html).not.toContain('data-variant="primary"');

    // Every untrusted HTML payload must be escaped through <Text />.
    expect(html).not.toContain('<script>xss()</script>');
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).not.toContain('<svg onload=x>');
    expect(html).not.toContain('<script>bad()</script>');
    expect(html).not.toContain('<b>urgent</b>');
    expect(html).toContain('&lt;script&gt;xss()&lt;/script&gt;');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  it('hides all mutation buttons for view-only (read) users and hides Analyze window for members', () => {
    const memberHtml = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'member' }),
      'member'
    );
    expect(memberHtml).not.toContain('Analyze window');
    expect(memberHtml).toContain(
      'Only administrators can trigger on-demand behavioral window analysis.'
    );
    expect(memberHtml).toContain('Acknowledge');
    expect(memberHtml).toContain('Promote to case');

    const readHtml = renderInApp(
      createElement(BehavioralIntelligenceView, { ...basePanelProps, role: 'read' }),
      'member'
    );
    expect(readHtml).not.toContain('Analyze window');
    expect(readHtml).not.toContain('>Acknowledge<');
    expect(readHtml).not.toContain('>Dismiss<');
    expect(readHtml).not.toContain('>Promote to case<');
    expect(readHtml).toContain('View-only access.');
  });

  it('renders neutral Not run pills (never go) when unanalyzed or not wired', () => {
    const notWiredHtml = renderInApp(
      createElement(BehavioralIntelligenceView, {
        ...basePanelProps,
        modelInfo: null,
        modelError: 'not_found',
        insights: null,
        insightsError: 'not_found',
        campaigns: [],
        campaignsError: 'not_found',
        role: 'admin',
      })
    );
    expect(notWiredHtml).toContain('Not run');
    expect(notWiredHtml).toContain('data-tone="neutral"');
    expect(notWiredHtml).not.toContain('data-tone="go"');
    expect(notWiredHtml).not.toContain('role="alert"');
  });

  it('renders CaseBehavioralView with h3 headings, match badges, and neutral empty state', () => {
    const populated = renderInApp(
      createElement(CaseBehavioralView, {
        caseId: '55555555-5555-4555-8555-555555555555',
        insights: [INSIGHT_PROMOTED_FIXTURE, INSIGHT_OPEN_FIXTURE],
        loading: false,
        error: null,
        role: 'admin',
        onReload: vi.fn(),
      })
    );
    expect(populated).toContain('ph-no-capture');
    expect(populated).toContain('<h3');
    expect(populated).not.toContain('<h2');
    expect(populated).toContain('Linked to case');
    expect(populated).toContain('Subject match');

    const empty = renderInApp(
      createElement(CaseBehavioralView, {
        caseId: '55555555-5555-4555-8555-555555555555',
        insights: [],
        loading: false,
        error: null,
        role: 'read',
        onReload: vi.fn(),
      })
    );
    expect(empty).toContain('Not run');
    expect(empty).toContain('data-tone="neutral"');
    expect(empty).not.toContain('data-tone="go"');
  });

  it('renders IdentityBehavioralView for user profiles and skips cleanly for organisation', () => {
    const orgHtml = renderInApp(
      createElement(IdentityBehavioralView, {
        kind: 'organisation',
        externalId: 'northwind-ledger',
        windowName: '24h',
        data: null,
        loading: false,
        error: null,
        role: 'admin',
        onWindowChange: vi.fn(),
        onReload: vi.fn(),
      })
    );
    expect(orgHtml).toContain('Not applicable');
    expect(orgHtml).toContain('lg:col-span-2');
    expect(orgHtml).toContain('ph-no-capture');
    expect(orgHtml).not.toContain('data-tone="go"');

    const userHtml = renderInApp(
      createElement(IdentityBehavioralView, {
        kind: 'user',
        externalId: 'alex@example.test',
        windowName: '24h',
        data: PROFILE_FIXTURE,
        loading: false,
        error: null,
        role: 'admin',
        onWindowChange: vi.fn(),
        onReload: vi.fn(),
      })
    );
    expect(userHtml).toContain('lg:col-span-2');
    expect(userHtml).toContain('ph-no-capture');
    expect(userHtml).toContain('Data exfiltration staging');
    expect(userHtml).toContain('88 / 100');
    expect(userHtml).toContain('OOD anomaly');
    expect(userHtml).toContain('Top feature attributions');
    expect(userHtml).toContain('Baseline deviations');
    expect(userHtml).toContain('Recent behavioral insights (1)');
    expect(userHtml).not.toContain('<script>escape_me()</script>');
    expect(userHtml).toContain('&lt;script&gt;escape_me()&lt;/script&gt;');
  });
});

describe('brand compliance and ASCII hygiene audit', () => {
  it('keeps behavioral-intelligence-panel.tsx strictly ASCII, free of raw hex colors, and calm copy', () => {
    const content = readFileSync(
      new URL('./behavioral-intelligence-panel.tsx', import.meta.url),
      'utf8'
    );
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(content).not.toContain('&#');
  });
});
