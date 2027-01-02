import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import {
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
  redteamActiveInputSchema,
  redteamCrawlInputSchema,
  redteamTemplatesInputSchema,
} from '@panoptes/core/redteam-active';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext } from '../ui.js';
import { RedteamActivePanel } from './redteam-active.js';
import {
  ACTIVE_RUNS,
  LEDGER_MAX_READS,
  LEDGER_PAGE_SIZE,
  NO_RUNS,
  activeCheckSurfaces,
  REVIEW_CONFLICT_SENTENCE,
  canReviewCandidates,
  defaultActiveChecksForm,
  defaultCrawlForm,
  defaultTemplatesForm,
  latestRuns,
  launchBlockerSentence,
  launchBlockers,
  ledgerMerge,
  ledgerQuery,
  ledgerStart,
  ledgerView,
  pendingCandidates,
  queueErrorSentence,
  queuedSentence,
  reviewErrorSentence,
  sealedPrincipals,
  validateActiveChecks,
  validateCrawl,
  validateTemplates,
  wholeNumber,
  type ActiveLedger,
} from './redteam-active-model.js';
import {
  redteamQueueResultSchema,
  redteamWorkflowDetailSchema,
  type RedteamWorkflowDetail,
} from './redteam-api.js';

const loadMock = vi.hoisted((): { data: unknown; loading: boolean; error: string | null } => ({
  data: null,
  loading: false,
  error: null,
}));
vi.mock('../load.js', () => ({
  useLoad: () => ({ ...loadMock, reload: () => {} }),
}));

const WORKFLOW_ID = '00000000-0000-4000-8000-000000000001';
const uuid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const outside = (text: string) => ({ untrusted: true, text }) as const;

const workflow = {
  id: WORKFLOW_ID,
  engagement_id: uuid(2),
  name: outside('Northwind Ledger active review'),
  mode: 'internal',
  environment: 'staging',
  source_repo: null,
  source_branch: null,
  source_commit: null,
  base_url: outside('https://example.test'),
  rate_limit: 5,
  write_acknowledged: true,
  execution_mode: 'offensive',
  auto_advance: true,
  budget_micros: 1000000,
  spent_micros: '0',
  stage: 'planned',
  summary: null,
  report_digest_sha256: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
} as const;

function finding(n: number, review_status: string, check_id: string | null = null) {
  return {
    id: uuid(1000 + n),
    workflow_id: WORKFLOW_ID,
    check_id,
    surface_id: null,
    title: outside(`Synthetic candidate ${n}`),
    severity: 'high',
    confidence: 'confirmed',
    reproduction: outside('Request the synthetic ledger with the marked parameter.'),
    impact: outside('Synthetic impact'),
    remediation: outside('Synthetic remediation'),
    finding_id: null,
    agent_run_id: null,
    review_status,
    created_at: '2026-01-02T00:00:00Z',
  };
}

function evidence(n: number, summary: string, created_at: string, check_id: string | null = null) {
  return {
    id: uuid(2000 + n),
    workflow_id: WORKFLOW_ID,
    check_id,
    kind: 'probe',
    summary: outside(summary),
    request_meta: outside('{}'),
    response_meta: outside('{}'),
    digest_sha256: 'a'.repeat(64),
    model_call_id: null,
    created_at,
  };
}

function surface(n: number, review_status: string) {
  return {
    id: uuid(3000 + n),
    workflow_id: WORKFLOW_ID,
    kind: 'route',
    location: outside(`/api/ledger/${n}`),
    method: 'GET',
    reach: 'user',
    note: null,
    source: outside('katana'),
    source_path: null,
    source_line: null,
    origin: 'deterministic',
    review_status,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function check(n: number, check_class: string) {
  return {
    id: uuid(4000 + n),
    workflow_id: WORKFLOW_ID,
    surface_id: uuid(3001),
    check_class,
    risk_score: 80,
    priority: 'high',
    rationale: outside('Synthetic rationale'),
    status: 'todo',
    note: null,
    unblock_reason: null,
    required_principals: 'none',
    auto_probe: 'http',
    review_status: 'pending',
    finding_id: null,
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function principal(n: number, sealed: boolean) {
  return {
    id: uuid(5000 + n),
    workflow_id: WORKFLOW_ID,
    name: outside(`user-${n}`),
    role: outside('user'),
    tenant: outside(`tenant-${n}`),
    description: null,
    authorization_masked: sealed ? outside('Configured') : null,
    authorization_fingerprint: sealed ? 'b'.repeat(64) : null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function detail(parts: Partial<Record<string, unknown>> = {}): RedteamWorkflowDetail {
  return redteamWorkflowDetailSchema.parse({
    workflow,
    scopes: [
      {
        id: uuid(6001),
        workflow_id: WORKFLOW_ID,
        pattern: outside('example.test'),
        exclude: false,
        note: null,
        created_at: '2026-01-01T00:00:00Z',
      },
    ],
    principals: [],
    surfaces: [],
    surfaces_next_cursor: null,
    checks: [],
    checks_next_cursor: null,
    evidence: [],
    evidence_next_cursor: null,
    agent_runs: [],
    agent_runs_next_cursor: null,
    findings: [],
    findings_next_cursor: null,
    artifacts: [],
    artifacts_next_cursor: null,
    metrics: { todo: 0, pass: 0, finding: 0, blocked: 0, na: 0, pending_agents: 0 },
    truncated: false,
    ...parts,
  });
}

describe('active-testing launch forms', () => {
  it('reads only whole numbers inside the bounds', () => {
    expect(wholeNumber(' 400 ', 10, 2000)).toBe(400);
    expect(wholeNumber('10', 10, 2000)).toBe(10);
    expect(wholeNumber('2000', 10, 2000)).toBe(2000);
    for (const raw of ['', ' ', '9', '2001', '2.5', '1e2', '-10', '+10', '0x10', '10 0', 'abc'])
      expect(wholeNumber(raw, 10, 2000), raw).toBeNull();
  });

  it('sends the default active run with every option explicit and no narrowing list', () => {
    const result = validateActiveChecks(WORKFLOW_ID, {
      ...defaultActiveChecksForm(),
      acknowledged: true,
    });
    expect(result).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        coverage: 'full',
        include_mutating: false,
        recheck: false,
        discover: true,
        max_requests: REDTEAM_ACTIVE_LIMITS.defaultRequests,
      },
    });
    if (result.ok) expect(redteamActiveInputSchema.safeParse(result.input).success).toBe(true);
  });

  it('narrows an active run in catalog order and drops repeated surfaces', () => {
    const result = validateActiveChecks(WORKFLOW_ID, {
      ...defaultActiveChecksForm(),
      surface_ids: [uuid(3002), uuid(3001), uuid(3002)],
      check_classes: ['xss', 'sqli'],
      principal_id: uuid(5001),
      coverage: 'ledger',
      include_mutating: true,
      recheck: true,
      discover: false,
      max_requests: '10',
      acknowledged: true,
    });
    expect(result).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        surface_ids: [uuid(3002), uuid(3001)],
        check_classes: ['sqli', 'xss'],
        principal_id: uuid(5001),
        coverage: 'ledger',
        include_mutating: true,
        recheck: true,
        discover: false,
        max_requests: 10,
      },
    });
    if (result.ok) expect(redteamActiveInputSchema.safeParse(result.input).success).toBe(true);
  });

  it('refuses an active run that is not acknowledged or is outside the schema bounds', () => {
    const result = validateActiveChecks(WORKFLOW_ID, {
      ...defaultActiveChecksForm(),
      surface_ids: Array.from({ length: REDTEAM_ACTIVE_LIMITS.maxSurfaces + 1 }, (_, n) =>
        uuid(3000 + n)
      ),
      check_classes: [],
      max_requests: String(REDTEAM_ACTIVE_LIMITS.maxRequests + 1),
    });
    expect(result).toEqual({
      ok: false,
      errors: {
        surface_ids:
          'Select at most 50 surfaces, or clear the selection to test every reviewed surface.',
        check_classes: 'Select at least one check class.',
        max_requests: 'Enter a whole number from 10 to 2000.',
        acknowledged: 'Acknowledge this run before you queue it.',
      },
    });
    const atLimit = validateActiveChecks(WORKFLOW_ID, {
      ...defaultActiveChecksForm(),
      surface_ids: Array.from({ length: REDTEAM_ACTIVE_LIMITS.maxSurfaces }, (_, n) =>
        uuid(3000 + n)
      ),
      max_requests: String(REDTEAM_ACTIVE_LIMITS.maxRequests),
      acknowledged: true,
    });
    expect(atLimit.ok).toBe(true);
  });

  it('holds a crawl to its depth and request bounds', () => {
    const ok = validateCrawl(WORKFLOW_ID, { ...defaultCrawlForm(), acknowledged: true });
    expect(ok).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        depth: REDTEAM_TOOL_LIMITS.crawlDefaultDepth,
        max_requests: REDTEAM_TOOL_LIMITS.crawlDefaultRequests,
      },
    });
    if (ok.ok) expect(redteamCrawlInputSchema.safeParse(ok.input).success).toBe(true);
    expect(
      validateCrawl(WORKFLOW_ID, {
        principal_id: '',
        depth: '0',
        max_requests: '5001',
        acknowledged: false,
      })
    ).toEqual({
      ok: false,
      errors: {
        depth: 'Enter a whole number from 1 to 5.',
        max_requests: 'Enter a whole number from 10 to 5000.',
        acknowledged: 'Acknowledge this run before you queue it.',
      },
    });
    expect(
      validateCrawl(WORKFLOW_ID, {
        principal_id: uuid(5001),
        depth: '5',
        max_requests: '5000',
        acknowledged: true,
      })
    ).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        principal_id: uuid(5001),
        depth: 5,
        max_requests: 5000,
      },
    });
    expect(
      validateCrawl(WORKFLOW_ID, { ...defaultCrawlForm(), depth: '6', acknowledged: true }).ok
    ).toBe(false);
  });

  it('refuses default logins without write methods and an empty profile list', () => {
    const ok = validateTemplates(WORKFLOW_ID, { ...defaultTemplatesForm(), acknowledged: true });
    expect(ok).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        profiles: ['exposures', 'misconfiguration'],
        include_mutating: false,
        max_requests: REDTEAM_TOOL_LIMITS.templatesDefaultRequests,
      },
    });
    if (ok.ok) expect(redteamTemplatesInputSchema.safeParse(ok.input).success).toBe(true);
    expect(
      validateTemplates(WORKFLOW_ID, {
        ...defaultTemplatesForm(),
        profiles: [],
        max_requests: '20001',
      })
    ).toEqual({
      ok: false,
      errors: {
        profiles: 'Select at least one template profile.',
        max_requests: 'Enter a whole number from 10 to 20000.',
        acknowledged: 'Acknowledge this run before you queue it.',
      },
    });
    const refused = validateTemplates(WORKFLOW_ID, {
      ...defaultTemplatesForm(),
      profiles: ['default-logins', 'cves'],
      acknowledged: true,
    });
    expect(refused).toEqual({
      ok: false,
      errors: {
        profiles:
          'Default logins sends sign-in requests. Tick Send write methods, or clear Default logins.',
      },
    });
    const allowed = validateTemplates(WORKFLOW_ID, {
      ...defaultTemplatesForm(),
      profiles: ['default-logins', 'cves'],
      include_mutating: true,
      max_requests: '20000',
      acknowledged: true,
    });
    expect(allowed).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        profiles: ['cves', 'default-logins'],
        include_mutating: true,
        max_requests: 20000,
      },
    });
    if (allowed.ok) expect(redteamTemplatesInputSchema.safeParse(allowed.input).success).toBe(true);
  });

  it('offers every class and profile of the capability schemas by default or by name', () => {
    expect(defaultActiveChecksForm().check_classes).toEqual([...REDTEAM_ACTIVE_CLASSES]);
    for (const profile of defaultTemplatesForm().profiles)
      expect(REDTEAM_TEMPLATE_PROFILES).toContain(profile);
  });
});

describe('active-testing availability and wording', () => {
  it('names each missing precondition and only the role for a member', () => {
    const ready = {
      isAdmin: true,
      executionMode: 'offensive',
      writeAcknowledged: true,
      includeRules: 1,
    };
    expect(launchBlockers(ready)).toEqual([]);
    expect(launchBlockers({ ...ready, isAdmin: false, executionMode: 'scans' })).toEqual(['role']);
    expect(launchBlockers({ ...ready, executionMode: 'hybrid', writeAcknowledged: false })).toEqual(
      ['mode', 'acknowledgement']
    );
    expect(launchBlockers({ ...ready, includeRules: 0 })).toEqual(['scope']);
    expect(launchBlockerSentence('mode', 'hybrid')).toContain('uses the hybrid execution mode');
    expect(launchBlockerSentence('acknowledgement', 'offensive')).toContain(
      'Acknowledge active testing'
    );
    expect(launchBlockerSentence('role', 'offensive')).toContain('active administrator');
    expect(launchBlockerSentence('scope', 'offensive')).toContain('no include scope rule');
  });

  it('lets members and administrators review, as the triage scope does', () => {
    expect(canReviewCandidates('admin')).toBe(true);
    expect(canReviewCandidates('member')).toBe(true);
    expect(canReviewCandidates('viewer')).toBe(false);
  });

  it('says queued, never run, and names a run that was already waiting', () => {
    for (const kind of ['active', 'crawl', 'templates'] as const) {
      const queued = queuedSentence(kind, false);
      expect(queued).toContain(ACTIVE_RUNS[kind].name);
      expect(queued).toContain('the run is queued');
      expect(queued).toContain('not executed work and has no results yet');
      expect(queued).not.toMatch(/completed|finished|succeeded|passed|no findings|0 findings/i);
      expect(queuedSentence(kind, true)).toContain(
        'a run is already queued or in progress for this workflow'
      );
      expect(queuedSentence(kind, true)).toContain('No second run was queued');
    }
  });

  it('keeps refusals specific and never claims a write that was refused', () => {
    expect(queueErrorSentence('forbidden')).toContain('Nothing was queued');
    expect(queueErrorSentence('invalid_input')).toContain('queued nothing');
    expect(queueErrorSentence('not_found')).toContain('Nothing was queued');
    expect(queueErrorSentence('internal')).toContain('may or may not be queued');
    expect(queueErrorSentence('conflict')).toBe(
      'This changed while you were working. Reload the page and try again.'
    );
    expect(reviewErrorSentence('forbidden')).toContain('No decision was saved');
    expect(reviewErrorSentence('not_found')).toContain('No decision was saved');
    expect(reviewErrorSentence('internal')).toContain('may or may not be saved');
    expect(REVIEW_CONFLICT_SENTENCE).toContain('Another reviewer already decided');
  });
});

describe('active-testing records', () => {
  it('selects sealed principals, reviewed surfaces and pending candidates', () => {
    const parsed = detail({
      principals: [principal(1, true), principal(2, false)],
      surfaces: [
        surface(1, 'not_required'),
        surface(2, 'pending'),
        surface(3, 'accepted'),
        surface(4, 'rejected'),
        { ...surface(5, 'accepted'), method: 'POST' },
        { ...surface(6, 'accepted'), method: 'HEAD' },
        { ...surface(7, 'accepted'), method: 'DELETE' },
        { ...surface(8, 'accepted'), kind: 'service', method: null },
        { ...surface(9, 'accepted'), kind: 'datastore', method: null },
      ],
      findings: [finding(1, 'pending'), finding(2, 'accepted'), finding(3, 'rejected')],
    });
    expect(sealedPrincipals(parsed.principals).map((item) => item.name.text)).toEqual(['user-1']);
    // What the planner tests: reviewed HTTP routes and services, never HEAD or DELETE.
    expect(activeCheckSurfaces(parsed.surfaces).map((item) => item.location.text)).toEqual([
      '/api/ledger/1',
      '/api/ledger/3',
      '/api/ledger/5',
      '/api/ledger/8',
    ]);
    expect(pendingCandidates(parsed.findings).map((item) => item.title.text)).toEqual([
      'Synthetic candidate 1',
    ]);
  });

  it('keeps the newest workflow-level summary of each run and ignores check evidence', () => {
    const parsed = detail({
      evidence: [
        evidence(1, 'Active checks run: 12 requests; 1 vulnerable.', '2026-01-03T00:00:00Z'),
        evidence(2, 'Active checks run: 40 requests; 0 vulnerable.', '2026-01-05T00:00:00Z'),
        evidence(3, 'Active checks run: 7 requests; 2 vulnerable.', '2026-01-04T00:00:00Z'),
        evidence(4, 'Crawl with katana: 30 requests, 9 endpoints seen.', '2026-01-04T00:00:00Z'),
        evidence(5, 'Active checks run: attached to a check.', '2026-01-09T00:00:00Z', uuid(4001)),
        evidence(6, 'Synthetic manual note', '2026-01-09T00:00:00Z'),
      ],
    });
    const runs = latestRuns(parsed.evidence);
    expect(runs.active?.summary.text).toBe('Active checks run: 40 requests; 0 vulnerable.');
    expect(runs.crawl?.summary.text).toBe('Crawl with katana: 30 requests, 9 endpoints seen.');
    expect(runs.templates).toBeNull();
    const later = detail({
      evidence: [
        evidence(
          7,
          'Template run with nuclei (exposures): 90 requests, 2 matches.',
          '2026-01-06T00:00:00Z'
        ),
        evidence(8, 'Active checks run: 3 requests; 0 vulnerable.', '2026-01-02T00:00:00Z'),
      ],
    });
    const merged = latestRuns(later.evidence, runs);
    expect(merged.active?.summary.text).toBe('Active checks run: 40 requests; 0 vulnerable.');
    expect(merged.templates?.summary.text).toContain('Template run with nuclei (exposures)');
    expect(latestRuns([])).toEqual(NO_RUNS);
  });
});

describe('active-testing ledger read', () => {
  it('asks for the widest page of each ledger first and one row of the lists it ignores', () => {
    expect(ledgerQuery(WORKFLOW_ID, ledgerStart())).toEqual({
      id: WORKFLOW_ID,
      agent_limit: 1,
      artifact_limit: 1,
      finding_limit: LEDGER_PAGE_SIZE,
      evidence_limit: LEDGER_PAGE_SIZE,
      surface_limit: LEDGER_PAGE_SIZE,
      check_limit: LEDGER_PAGE_SIZE,
    });
  });

  it('finishes after one read when every ledger fits one page', () => {
    const progress = ledgerMerge(
      ledgerStart(),
      detail({
        findings: [finding(1, 'pending', uuid(4001)), finding(2, 'accepted')],
        checks: [check(1, 'sqli')],
        surfaces: [surface(1, 'accepted')],
        evidence: [evidence(1, 'Active checks run: 5 requests.', '2026-01-03T00:00:00Z')],
      })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toBeNull();
    const view = ledgerView(progress);
    expect(view.candidates.map((item) => item.title.text)).toEqual(['Synthetic candidate 1']);
    expect(view.checkClasses[uuid(4001)]).toBe('sqli');
    expect(view.surfaces).toHaveLength(1);
    expect(view.runs.active?.summary.text).toBe('Active checks run: 5 requests.');
    expect(view.partial).toEqual({
      findings: false,
      evidence: false,
      surfaces: false,
      checks: false,
    });
  });

  it('follows each cursor to its end and stops reading checks once every class is known', () => {
    let progress = ledgerMerge(
      ledgerStart(),
      detail({
        findings: [finding(1, 'pending', uuid(4001))],
        findings_next_cursor: 'findings-2',
        evidence: [evidence(1, 'Active checks run: old.', '2026-01-03T00:00:00Z')],
        evidence_next_cursor: 'evidence-2',
        checks: [check(1, 'sqli')],
        checks_next_cursor: 'checks-2',
      })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toEqual({
      id: WORKFLOW_ID,
      agent_limit: 1,
      artifact_limit: 1,
      finding_limit: LEDGER_PAGE_SIZE,
      finding_cursor: 'findings-2',
      evidence_limit: LEDGER_PAGE_SIZE,
      evidence_cursor: 'evidence-2',
      surface_limit: 1,
      check_limit: LEDGER_PAGE_SIZE,
      check_cursor: 'checks-2',
    });
    progress = ledgerMerge(
      progress,
      detail({
        // The surface list ended on the first read. Its one-row answer here is not merged.
        surfaces: [surface(9, 'accepted')],
        surfaces_next_cursor: 'ignored',
        findings: [finding(2, 'pending', uuid(4002))],
        evidence: [evidence(2, 'Active checks run: new.', '2026-01-08T00:00:00Z')],
        evidence_next_cursor: 'evidence-3',
        checks: [check(2, 'xss')],
        checks_next_cursor: 'checks-3',
      })
    );
    expect(ledgerView(progress).surfaces).toEqual([]);
    // Findings ended and both candidates have a class, so checks stop while evidence goes on.
    expect(ledgerQuery(WORKFLOW_ID, progress)).toEqual({
      id: WORKFLOW_ID,
      agent_limit: 1,
      artifact_limit: 1,
      finding_limit: 1,
      evidence_limit: LEDGER_PAGE_SIZE,
      evidence_cursor: 'evidence-3',
      surface_limit: 1,
      check_limit: 1,
    });
    progress = ledgerMerge(
      progress,
      detail({ findings: [finding(3, 'pending')], checks: [check(3, 'ssti')] })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toBeNull();
    const view = ledgerView(progress);
    expect(view.candidates.map((item) => item.title.text)).toEqual([
      'Synthetic candidate 1',
      'Synthetic candidate 2',
    ]);
    expect(view.checkClasses).toEqual({ [uuid(4001)]: 'sqli', [uuid(4002)]: 'xss' });
    expect(view.runs.active?.summary.text).toBe('Active checks run: new.');
    expect(view.partial).toEqual({
      findings: false,
      evidence: false,
      surfaces: false,
      checks: false,
    });
  });

  it('stops at the bound and reports each unfinished ledger as partly read', () => {
    let progress = ledgerStart();
    let reads = 0;
    while (ledgerQuery(WORKFLOW_ID, progress) !== null) {
      reads += 1;
      progress = ledgerMerge(
        progress,
        detail({
          findings: [finding(reads, 'pending', uuid(4900))],
          findings_next_cursor: `findings-${reads}`,
          evidence_next_cursor: `evidence-${reads}`,
          surfaces_next_cursor: `surfaces-${reads}`,
          checks: [check(reads, 'sqli')],
          checks_next_cursor: `checks-${reads}`,
        })
      );
    }
    expect(reads).toBe(LEDGER_MAX_READS);
    const view = ledgerView(progress);
    expect(view.candidates).toHaveLength(LEDGER_MAX_READS);
    expect(view.rowBound).toBe(LEDGER_PAGE_SIZE * LEDGER_MAX_READS);
    expect(view.partial).toEqual({ findings: true, evidence: true, surfaces: true, checks: true });
  });
});

describe('active-testing browser contracts', () => {
  it('reads a queue answer as a job, with its deduplicated flag', () => {
    const parsed = redteamQueueResultSchema.parse({
      workflow,
      scan_job: { id: uuid(7001), kind: 'redteam.active', state: 'queued', deduplicated: true },
    });
    expect(parsed.scan_job).toEqual({
      id: uuid(7001),
      kind: 'redteam.active',
      state: 'queued',
      deduplicated: true,
    });
    expect(
      redteamQueueResultSchema.safeParse({ workflow, scan_job: { id: uuid(7001) } }).success
    ).toBe(false);
  });
});

function renderPanel(
  role: Account['role'],
  parts: { execution_mode?: string; write_acknowledged?: boolean } = {}
): string {
  const never = (): Promise<never> => new Promise<never>(() => {});
  const api: ApiClient = {
    call: vi.fn(() => never()),
    chatgpt: vi.fn(() => never()),
    session: vi.fn(() => never()),
    openAccess: vi.fn(() => never()),
    exchange: vi.fn(() => never()),
    signOut: vi.fn(() => Promise.resolve()),
    capabilityNames: vi.fn(() => Promise.resolve([])),
    mcpOnboarding: vi.fn(() => never()),
  };
  const account: Account = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'security@example.com',
    display_name: 'Security Lead',
    role,
  };
  const analytics = { track: vi.fn(), flush: vi.fn() } as unknown as SiteAnalytics;
  const shown = detail({ workflow: { ...workflow, ...parts } });
  return renderToStaticMarkup(
    createElement(
      AppContext.Provider,
      { value: { api, analytics, account, cloudflareAccess: false } },
      createElement(RedteamActivePanel, {
        workflow: shown.workflow,
        detail: shown,
        busy: false,
        onChanged: () => {},
      })
    )
  );
}

describe('active-testing panel', () => {
  const ledger: ActiveLedger = ledgerView(
    ledgerMerge(
      ledgerStart(),
      detail({
        findings: [finding(1, 'pending', uuid(4001))],
        checks: [check(1, 'sqli')],
        evidence: [evidence(1, 'Active checks run: 5 requests.', '2026-01-03T00:00:00Z')],
      })
    )
  );

  it('offers the three runs to an administrator of an acknowledged offensive workflow', () => {
    Object.assign(loadMock, { data: ledger, loading: false, error: null });
    const html = renderPanel('admin');
    for (const name of ['Run active checks', 'Crawl for endpoints', 'Run template checks'])
      expect(html).toContain(`>${name}</button>`);
    expect(html).not.toContain('cannot be queued on this workflow yet');
    expect(html).toContain('Synthetic candidate 1');
    expect(html).toContain('Accept candidate');
    expect(html).toContain('Reject candidate');
    expect(html).toContain('Active checks run: 5 requests.');
    expect(html).toContain('No run summary recorded.');
  });

  it('explains what is missing instead of showing unavailable run buttons', () => {
    Object.assign(loadMock, { data: ledger, loading: false, error: null });
    const html = renderPanel('admin', { execution_mode: 'hybrid', write_acknowledged: false });
    expect(html).toContain('cannot be queued on this workflow yet');
    expect(html).toContain('uses the hybrid execution mode');
    expect(html).toContain('Active testing is not acknowledged on this workflow.');
    for (const name of ['Run active checks', 'Crawl for endpoints', 'Run template checks'])
      expect(html).not.toContain(`>${name}</button>`);
    // Review needs triage, not the launch preconditions.
    expect(html).toContain('Accept candidate');
  });

  it('hides queueing from a member and keeps candidate review', () => {
    Object.assign(loadMock, { data: ledger, loading: false, error: null });
    const html = renderPanel('member');
    expect(html).toContain('Only an active administrator can queue');
    expect(html).toContain('You can still review the candidates below.');
    expect(html).not.toContain('cannot be queued on this workflow yet');
    expect(html).not.toContain('>Run active checks</button>');
    expect(html).toContain('Accept candidate');
  });

  it('never shows an empty review queue for a read that failed or is still running', () => {
    Object.assign(loadMock, { data: null, loading: true, error: null });
    let html = renderPanel('admin');
    expect(html).toContain('Reading candidates...');
    expect(html).not.toContain('No candidate waits for review');
    Object.assign(loadMock, { data: null, loading: false, error: 'internal' });
    html = renderPanel('admin');
    expect(html).toContain('Candidates were not read.');
    expect(html).toContain('Run summaries were not read.');
    expect(html).toContain('>Retry</button>');
    expect(html).not.toContain('No candidate waits for review');
    expect(html).not.toContain('No run summary recorded.');
    Object.assign(loadMock, {
      data: { ...ledger, candidates: [] },
      loading: false,
      error: null,
    });
    html = renderPanel('admin');
    expect(html).toContain('No candidate waits for review.');
  });
});
