import { readFileSync } from 'node:fs';
import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { searchMenu } from '../routes.js';
import { AppContext, PlaceContext } from '../ui.js';
import { EventsScreen } from './events.js';
import {
  SiemWorkspace,
  SiemWorkspaceView,
  buildCorrelationRuleDefinition,
  buildSiemSummaryMarkdown,
  canTriageSiemRole,
  formatDecimalCount,
  formatEps,
  isAdminSiemRole,
  siemAttackStoriesSchema,
  siemIocTypeLabel,
  siemIocsListSchema,
  siemLayerLabel,
  siemOutcomeTone,
  siemRulesListSchema,
  siemSearchSchema,
  siemSourceTypeLabel,
  siemStatsSchema,
  validateCorrelationRuleForm,
  validateIocInput,
  type SiemAttackStories,
  type SiemIocsList,
  type SiemRulesList,
  type SiemSearch,
  type SiemStats,
} from './siem-workspace.js';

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
      createElement(PlaceContext.Provider, { value: 'Detection' }, node)
    )
  );
}

const SAMPLE_STATS: SiemStats = {
  hours: 24,
  total_events: '482190',
  error_events: '1240',
  blocked_events: '3890',
  high_crit_events: '42',
  avg_eps: 5.58,
  by_source: [
    {
      source_type: 'waf_http',
      source_name: { untrusted: true, text: 'cloudflare-edge-waf' },
      event_count: '310000',
      blocked_count: '3800',
      high_crit_count: '24',
    },
    {
      source_type: 'cloud_audit',
      source_name: { untrusted: true, text: 'aws-cloudtrail-prod' },
      event_count: '172190',
      blocked_count: '90',
      high_crit_count: '18',
    },
  ],
  hourly: [
    {
      bucket_start: '2026-12-28T12:00:00.000Z',
      event_count: '21400',
      error_count: '65',
      blocked_count: '190',
      high_crit_count: '4',
    },
  ],
  siem_partition_count: 15,
  edr_partition_count: 15,
};

const SAMPLE_SEARCH: SiemSearch = {
  total_in_window: 1,
  items: [
    {
      id: '7701',
      observed_at: '2026-12-28T12:42:00.000Z',
      source_type: 'waf_http',
      source_name: { untrusted: true, text: 'cloudflare-edge-waf' },
      category: 'http',
      action: 'waf_block',
      outcome: 'blocked',
      severity: 'high',
      host: { untrusted: true, text: 'api.example.com' },
      actor: { untrusted: true, text: 'anonymous' },
      target: { untrusted: true, text: '/api/v1/orders' },
      src_ip: '198.51.100.42',
      dest_ip: '203.0.113.10',
      src_country: 'US',
      http_method: 'GET',
      http_path: { untrusted: true, text: '/api/v1/orders?id=1%20UNION%20SELECT%20<img%20src=x>' },
      http_status: 403,
      waf_action: 'block',
      waf_rule_id: { untrusted: true, text: 'cf-sqli-001' },
      user_agent: { untrusted: true, text: 'sqlmap/1.8' },
      message: { untrusted: true, text: 'Blocked SQL injection attempt against orders endpoint.' },
      tags: ['sqli', 'waf_http'],
      indicators: { untrusted: true, text: '["198.51.100.42"]' },
      mitre_techniques: ['T1190'],
      attrs: { untrusted: true, text: '{"ray_id":"demo-ray-1"}' },
    },
  ],
};

const SAMPLE_STORIES: SiemAttackStories = {
  stories: [
    {
      story_id: 'story-northwind-001',
      title: { untrusted: true, text: 'Edge SQLi probe linked to container shell execution' },
      severity: 'critical',
      confidence: 0.92,
      shared_entities: [
        { untrusted: true, text: '198.51.100.42' },
        { untrusted: true, text: 'prod-api-01.example.test' },
      ],
      layers: ['siem', 'ebpf_edr', 'behavioral_ml', 'findings'],
      mitre_techniques: ['T1190', 'T1059.004'],
      summary: {
        untrusted: true,
        text: 'Correlated 4 signals across SIEM WAF blocks, eBPF process exec, Behavioral ML, and an open SQLi finding.',
      },
      timeline: [
        {
          at: '2026-12-28T12:40:00.000Z',
          layer: 'siem',
          title: { untrusted: true, text: 'WAF blocked SQLi probe on /api/v1/orders' },
          severity: 'high',
        },
        {
          at: '2026-12-28T12:42:00.000Z',
          layer: 'ebpf_edr',
          title: { untrusted: true, text: 'Container spawned /bin/sh from node worker' },
          severity: 'critical',
        },
      ],
      temporary_mitigation_guidance:
        'Keep temporary WAF rule cf-sqli-001 in enforcing mode and rate-limit 198.51.100.42 while deploying the fix.',
      root_cause_remediation_guidance:
        'Replace string-concatenated SQL in demo/api-service with parameterized queries and re-scan.',
    },
  ],
};

const SAMPLE_IOCS: SiemIocsList = {
  active_count: 2,
  items: [
    {
      id: '11111111-2222-4333-8444-555555555555',
      ioc_type: 'cidr',
      ioc_value: { untrusted: true, text: '198.51.100.0/24' },
      severity: 'high',
      confidence: 90,
      source: { untrusted: true, text: 'soc-analyst' },
      description: { untrusted: true, text: 'Observed automated credential stuffing range.' },
      tags: ['scanner', 'credential_stuffing'],
      active: true,
      expires_at: '2027-01-15T00:00:00.000Z',
    },
    {
      id: '22222222-3333-4444-8555-666666666666',
      ioc_type: 'sha256',
      ioc_value: { untrusted: true, text: 'c'.repeat(64) },
      severity: 'critical',
      confidence: 95,
      source: { untrusted: true, text: 'malware-feed' },
      description: null,
      tags: [],
      active: false,
      expires_at: null,
    },
  ],
};

const SAMPLE_RULES: SiemRulesList = {
  builtin_count: 1,
  custom_count: 1,
  enabled_count: 2,
  items: [
    {
      id: null,
      rule_key: 'siem:waf_sqli_burst',
      title: { untrusted: true, text: 'Repeated WAF SQLi probes from single IP' },
      description: { untrusted: true, text: 'Detects 10 or more WAF SQLi hits within 5 minutes.' },
      severity: 'high',
      enabled: true,
      builtin: true,
      definition: {
        untrusted: true,
        text: '{"mode":"threshold","where":[{"field":"tags","contains":"sqli"}],"group_by":["src_ip"],"window_seconds":300,"threshold":10}',
      },
      mitre_techniques: ['T1190'],
      last_run_at: '2026-12-28T12:45:00.000Z',
      hits_24h: 7,
    },
    {
      id: '33333333-4444-4555-8666-777777777777',
      rule_key: 'custom:k8s_secret_read',
      title: { untrusted: true, text: 'Kubernetes secret list outside CI' },
      description: {
        untrusted: true,
        text: 'Alerts on k8s_audit secret reads from unknown actors.',
      },
      severity: 'medium',
      enabled: false,
      builtin: false,
      definition: {
        untrusted: true,
        text: '{"mode":"single","where":[{"field":"source_type","equals":"k8s_audit"}]}',
      },
      mitre_techniques: ['T1552.007'],
      last_run_at: null,
      hits_24h: 0,
    },
  ],
};

function makeViewProps(overrides: Partial<Parameters<typeof SiemWorkspaceView>[0]> = {}) {
  return {
    subTab: 'explorer' as const,
    onSubTabChange: vi.fn(),
    canTriage: true,
    isAdmin: true,
    notWired: false,
    windowHours: 24,
    onWindowHoursChange: vi.fn(),
    stats: SAMPLE_STATS,
    statsLoading: false,
    statsError: null,
    onReloadStats: vi.fn(),
    searchData: SAMPLE_SEARCH,
    searchLoading: false,
    searchError: null,
    onReloadSearch: vi.fn(),
    storiesData: SAMPLE_STORIES,
    storiesLoading: false,
    storiesError: null,
    onReloadStories: vi.fn(),
    iocsData: SAMPLE_IOCS,
    iocsLoading: false,
    iocsError: null,
    onReloadIocs: vi.fn(),
    rulesData: SAMPLE_RULES,
    rulesLoading: false,
    rulesError: null,
    onReloadRules: vi.fn(),
    sourceType: '',
    onSourceTypeChange: vi.fn(),
    severity: '',
    onSeverityChange: vi.fn(),
    outcome: '',
    onOutcomeChange: vi.fn(),
    searchQuery: '',
    onSearchQueryChange: vi.fn(),
    wafRuleId: '',
    onWafRuleIdChange: vi.fn(),
    onClearExplorerFilters: vi.fn(),
    selectedEventKey: null,
    onSelectEventKey: vi.fn(),
    iocTypeFilter: '',
    onIocTypeFilterChange: vi.fn(),
    iocActiveOnly: true,
    onIocActiveOnlyChange: vi.fn(),
    onOpenAddIoc: vi.fn(),
    onRequestRevokeIoc: vi.fn(),
    onOpenAddRule: vi.fn(),
    onToggleRuleEnabled: vi.fn(),
    onRefreshAll: vi.fn(),
    onCopySummary: vi.fn(),
    actionBusy: false,
    actionFeedback: null,
    ...overrides,
  };
}

describe('High-Volume Partitioned SIEM Workspace schemas, validators, and views', () => {
  it('validates all SIEM wire schemas and rejects unwrapped untrusted fields', () => {
    expect(siemStatsSchema.safeParse(SAMPLE_STATS).success).toBe(true);
    expect(siemSearchSchema.safeParse(SAMPLE_SEARCH).success).toBe(true);
    expect(siemAttackStoriesSchema.safeParse(SAMPLE_STORIES).success).toBe(true);
    expect(siemIocsListSchema.safeParse(SAMPLE_IOCS).success).toBe(true);
    expect(siemRulesListSchema.safeParse(SAMPLE_RULES).success).toBe(true);

    // Reject unwrapped source_name, http_path, ioc_value, and shared_entities
    expect(
      siemSearchSchema.safeParse({
        ...SAMPLE_SEARCH,
        items: [{ ...SAMPLE_SEARCH.items[0], source_name: 'raw-source' }],
      }).success
    ).toBe(false);
    expect(
      siemSearchSchema.safeParse({
        ...SAMPLE_SEARCH,
        items: [{ ...SAMPLE_SEARCH.items[0], http_path: '/raw/path' }],
      }).success
    ).toBe(false);
    expect(
      siemIocsListSchema.safeParse({
        ...SAMPLE_IOCS,
        items: [{ ...SAMPLE_IOCS.items[0], ioc_value: '198.51.100.0/24' }],
      }).success
    ).toBe(false);
    expect(
      siemAttackStoriesSchema.safeParse({
        stories: [{ ...SAMPLE_STORIES.stories[0], shared_entities: ['198.51.100.42'] }],
      }).success
    ).toBe(false);
  });

  it('validates IOC and zero-regex correlation rule builders and formats helpers cleanly', () => {
    expect(canTriageSiemRole('admin')).toBe(true);
    expect(canTriageSiemRole('member')).toBe(true);
    expect(canTriageSiemRole('viewer')).toBe(false);
    expect(isAdminSiemRole('admin')).toBe(true);
    expect(isAdminSiemRole('member')).toBe(false);

    expect(siemSourceTypeLabel('ocsf')).toBe('OCSF');
    expect(siemSourceTypeLabel('waf_http')).toBe('WAF / HTTP');
    expect(siemSourceTypeLabel('k8s_audit')).toBe('K8s Audit');
    expect(siemOutcomeTone('blocked')).toBe('stop');
    expect(siemOutcomeTone('success')).toBe('go');
    expect(siemIocTypeLabel('sha256')).toBe('SHA-256');
    expect(siemLayerLabel('behavioral_ml')).toBe('Behavioral ML');
    expect(formatDecimalCount('482190')).toBe('482,190');
    expect(formatEps(5.58)).toBe('5.58');
    expect(formatEps(125.4)).toBe('125');

    expect(
      validateIocInput({
        iocType: 'sha256',
        iocValue: 'not-a-sha',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('64 hexadecimal');
    expect(
      validateIocInput({
        iocType: 'ja3',
        iocValue: 'short',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('32 hexadecimal');
    expect(
      validateIocInput({
        iocType: 'cidr',
        iocValue: '198.51.100.1',
        confidence: 80,
        source: 'soc',
      })
    ).toContain('prefix length');
    expect(
      validateIocInput({
        iocType: 'ip',
        iocValue: '198.51.100.42',
        confidence: 90,
        source: 'soc-analyst',
      })
    ).toBeNull();

    expect(
      validateCorrelationRuleForm({
        ruleKey: 'INVALID KEY',
        title: 'Test',
        description: 'Desc',
      })
    ).toContain('lowercase letter');
    expect(
      validateCorrelationRuleForm({
        ruleKey: 'custom:waf_burst',
        title: 'WAF burst',
        description: 'Detects bursts',
      })
    ).toBeNull();

    const threshRule = buildCorrelationRuleDefinition({
      mode: 'threshold',
      field: 'outcome',
      operator: 'equals',
      value: 'blocked',
      groupBy: 'src_ip',
      windowSeconds: 300,
      threshold: 10,
    });
    expect(threshRule.ok).toBe(true);
    if (threshRule.ok) {
      expect(threshRule.definition).toMatchObject({
        mode: 'threshold',
        group_by: ['src_ip'],
        window_seconds: 300,
        threshold: 10,
      });
    }

    const md = buildSiemSummaryMarkdown(SAMPLE_STATS, SAMPLE_STORIES, '2026-12-28T13:00:00Z');
    expect(md).toContain('482,190');
    expect(md).toContain('15 SIEM, 15 EDR');
    expect(md).toContain('Edge SQLi probe linked to container shell execution');
  });

  it('renders all 5 SIEM sub-tabs cleanly and escapes untrusted HTML', () => {
    const explorerHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'explorer' }))
    );
    expect(explorerHtml).toContain('ph-no-capture');
    expect(explorerHtml).toContain('Events in window');
    expect(explorerHtml).toContain('482,190');
    expect(explorerHtml).toContain('Avg EPS');
    expect(explorerHtml).toContain('5.58');
    expect(explorerHtml).toContain('Active DB partitions');
    expect(explorerHtml).toContain('30 (15 SIEM / 15 EDR)');
    expect(explorerHtml).toContain('WAF / HTTP');
    expect(explorerHtml).toContain('cf-sqli-001');
    expect(explorerHtml).toContain('sqlmap/1.8');
    expect(explorerHtml).not.toContain('<img%20src=x>');
    expect(explorerHtml).toContain('&lt;img%20src=x&gt;');

    const rollupsHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'rollups' }))
    );
    expect(rollupsHtml).toContain('Volume by source (24h)');
    expect(rollupsHtml).toContain('cloudflare-edge-waf');
    expect(rollupsHtml).toContain('aws-cloudtrail-prod');
    expect(rollupsHtml).toContain('Hourly ingestion rollups (UTC)');
    expect(rollupsHtml).toContain('21,400');

    const storiesHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'stories' }))
    );
    expect(storiesHtml).toContain('Edge SQLi probe linked to container shell execution');
    expect(storiesHtml).toContain('92% confidence');
    expect(storiesHtml).toContain('Behavioral ML');
    expect(storiesHtml).toContain('eBPF EDR');
    expect(storiesHtml).toContain('198.51.100.42');
    expect(storiesHtml).toContain('Temporary mitigation (not a fix)');
    expect(storiesHtml).toContain('Root-cause remediation guidance');

    const iocsHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'iocs', canTriage: true }))
    );
    expect(iocsHtml).toContain('198.51.100.0/24');
    expect(iocsHtml).toContain('Add IOC');
    expect(iocsHtml).toContain('Revoke IOC');

    const rulesHtml = renderInApp(
      createElement(SiemWorkspaceView, makeViewProps({ subTab: 'rules', isAdmin: true }))
    );
    expect(rulesHtml).toContain('siem:waf_sqli_burst');
    expect(rulesHtml).toContain('Built-in');
    expect(rulesHtml).toContain('Custom');
    expect(rulesHtml).toContain('Save correlation rule');
    expect(rulesHtml).toContain('Pause');
    expect(rulesHtml).toContain('Enable');
  });

  it('enforces role gating for read-only and non-admin users', () => {
    const roIocs = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({ subTab: 'iocs', canTriage: false, isAdmin: false })
      )
    );
    expect(roIocs).not.toContain('Add IOC');
    expect(roIocs).not.toContain('Revoke IOC');
    expect(roIocs).toContain('Read-only access.');

    const memberRules = renderInApp(
      createElement(
        SiemWorkspaceView,
        makeViewProps({ subTab: 'rules', canTriage: true, isAdmin: false })
      )
    );
    expect(memberRules).not.toContain('Save correlation rule');
    expect(memberRules).not.toContain('>Pause<');
    expect(memberRules).toContain('Administrators manage custom SIEM correlation rules.');
  });

  it('preserves EventsScreen Event log default + Hunt + new SIEM button and route aliases', () => {
    const eventsHtml = renderInApp(createElement(EventsScreen));
    expect(eventsHtml).toContain('Event log');
    expect(eventsHtml).toContain('Hunt');
    expect(eventsHtml).toContain('SIEM');
    // Event log remains default pressed button
    expect(eventsHtml).toMatch(/aria-pressed="true"[^>]*>.*Event log/);

    const containerHtml = renderInApp(createElement(SiemWorkspace));
    expect(containerHtml).toContain('High-Volume Partitioned SIEM');
    expect(containerHtml).toContain('Not run');

    const names = (q: string) =>
      searchMenu(false, q).flatMap((area) => area.tabs.map((t) => t.name));
    expect(names('ebpf')).toEqual(['cloud-posture']);
    expect(names('tetragon')).toEqual(['cloud-posture']);
    expect(names('siem')).toEqual(['events']);
    expect(names('ocsf')).toEqual(['events']);
    expect(names('attack stories')).toEqual(['events']);
  });

  it('enforces Brand Guide pure ASCII and zero raw hex colors', () => {
    for (const file of ['./siem-workspace.tsx', './events.tsx', '../routes.ts']) {
      const content = readFileSync(new URL(file, import.meta.url), 'utf8');
      for (let i = 0; i < content.length; i += 1) {
        expect(content.charCodeAt(i), `${file} non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
      }
      expect(content, `${file} contains raw hex color`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    }
  });
});
