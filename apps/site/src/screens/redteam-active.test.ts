import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import {
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_ASSESSMENT_STAGES,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
  redteamActiveInputSchema,
  redteamAssessmentInputSchema,
  redteamCrawlInputSchema,
  redteamTemplatesInputSchema,
} from '@panoptes/core/redteam-active';
import type { SiteAnalytics } from '../analytics.js';
import type { Account, ApiClient } from '../api.js';
import { AppContext } from '../ui.js';
import { RedteamActivePanel } from './redteam-active.js';
import {
  ACTIVE_RUNS,
  ASSESSMENT_LIMITS,
  ASSESSMENT_STAGE_LABELS,
  CANDIDATE_LIMIT_MAX,
  CANDIDATE_PAGE_SIZE,
  LEDGER_MAX_READS,
  LEDGER_PAGE_SIZE,
  NO_RUNS,
  activeCheckSurfaces,
  assessmentErrorSentence,
  assessmentQueuedSentence,
  REVIEW_CONFLICT_SENTENCE,
  REVIEW_NOTE_MAX,
  canReviewCandidates,
  candidateCheckIds,
  candidateCheckLabel,
  candidateCountSentence,
  candidateMerge,
  candidatePageStamp,
  candidatePageUsable,
  candidateNext,
  candidateQuery,
  candidateSurfaceLabel,
  candidateView,
  checkClassMerge,
  checkClassQuery,
  checkClassRestart,
  checkClassStart,
  defaultActiveChecksForm,
  defaultAssessmentForm,
  defaultCrawlForm,
  defaultTemplatesForm,
  latestAssessmentNote,
  latestRuns,
  launchBlockerSentence,
  launchBlockers,
  ledgerMerge,
  ledgerQuery,
  ledgerStart,
  ledgerView,
  queueErrorSentence,
  queuedSentence,
  reviewErrorSentence,
  sealedPrincipals,
  validateActiveChecks,
  validateAssessment,
  validateCrawl,
  validateTemplates,
  wholeNumber,
  type CandidateReviews,
  type CandidateList,
  type CheckClassProgress,
  type LedgerProgress,
} from './redteam-active-model.js';
import {
  redteamAssessmentResultSchema,
  redteamCandidateListSchema,
  redteamQueueResultSchema,
  redteamWorkflowDetailSchema,
  type RedteamWorkflowDetail,
} from './redteam-api.js';

// The panel makes three reads, and each load names its read at the start of its key.
type Read = 'candidates' | 'ledger' | 'checks';
interface LoadState {
  data: unknown;
  loading: boolean;
  error: string | null;
}
const loadMock = vi.hoisted((): Record<Read, LoadState> => ({
  candidates: { data: null, loading: false, error: null },
  ledger: { data: null, loading: false, error: null },
  checks: { data: null, loading: false, error: null },
}));
vi.mock('../load.js', () => ({
  useLoad: (_load: unknown, key: string) => ({
    ...loadMock[key.slice(0, key.indexOf(':')) as Read],
    reload: () => {},
  }),
}));
/** What the three reads of the panel answer in the next render. A read left out has no answer. */
function setReads(reads: Partial<Record<Read, Partial<LoadState>>>): void {
  for (const read of ['candidates', 'ledger', 'checks'] as const)
    loadMock[read] = { data: null, loading: false, error: null, ...reads[read] };
}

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

function evidence(
  n: number,
  summary: string,
  created_at: string,
  check_id: string | null = null,
  request_meta = '{}'
) {
  return {
    id: uuid(2000 + n),
    workflow_id: WORKFLOW_ID,
    check_id,
    kind: 'probe',
    summary: outside(summary),
    request_meta: outside(request_meta),
    response_meta: outside('{}'),
    digest_sha256: 'a'.repeat(64),
    model_call_id: null,
    created_at,
  };
}

/** A note as the scanner stores it for a full assessment, with the request record as JSON text. */
function assessmentNote(n: number, summary: string, created_at: string, stage = 'crawl') {
  return evidence(n, summary, created_at, null, JSON.stringify({ assessment: true, stage }));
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
        include_timing: true,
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
      include_timing: false,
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
        include_timing: false,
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
    for (const profile of defaultAssessmentForm().profiles)
      expect(REDTEAM_TEMPLATE_PROFILES).toContain(profile);
    expect(Object.keys(ASSESSMENT_STAGE_LABELS)).toEqual([...REDTEAM_ASSESSMENT_STAGES]);
  });
});

describe('full assessment launch form', () => {
  it('starts with every stage, both opt-ins off and delays on, and is not acknowledged', () => {
    expect(defaultAssessmentForm()).toEqual({
      stages: ['crawl', 'active', 'templates'],
      accept_discovered: false,
      include_mutating: false,
      include_timing: true,
      profiles: ['exposures', 'misconfiguration', 'dast'],
      principal_id: '',
      acknowledged: false,
    });
  });

  it('sends the default assessment with every option explicit, as the schema defaults it', () => {
    const result = validateAssessment(WORKFLOW_ID, {
      ...defaultAssessmentForm(),
      acknowledged: true,
    });
    expect(result).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        stages: ['crawl', 'active', 'templates'],
        accept_discovered: false,
        include_mutating: false,
        include_timing: true,
        coverage: 'full',
        depth: REDTEAM_TOOL_LIMITS.crawlDefaultDepth,
        profiles: ['exposures', 'misconfiguration', 'dast'],
        crawl_max_requests: REDTEAM_TOOL_LIMITS.crawlDefaultRequests,
        active_max_requests: REDTEAM_ACTIVE_LIMITS.maxRequests,
        templates_max_requests: REDTEAM_TOOL_LIMITS.templatesDefaultRequests,
      },
    });
    // The dialog states these limits, so they must be the ones the server would apply itself.
    const defaults = redteamAssessmentInputSchema.parse({
      workflow_id: WORKFLOW_ID,
      acknowledged: true,
    });
    if (result.ok) expect(result.input).toEqual(defaults);
    expect(ASSESSMENT_LIMITS).toEqual({
      depth: defaults.depth,
      crawl_max_requests: defaults.crawl_max_requests,
      coverage: defaults.coverage,
      active_max_requests: defaults.active_max_requests,
      templates_max_requests: defaults.templates_max_requests,
    });
  });

  it('sends stages and profiles once each in the fixed order, with the selected stages only', () => {
    const result = validateAssessment(WORKFLOW_ID, {
      stages: ['templates', 'crawl', 'templates'],
      accept_discovered: true,
      include_mutating: true,
      // The active stage is left out, so its delay option is not sent.
      include_timing: false,
      profiles: ['default-logins', 'cves', 'cves'],
      principal_id: uuid(5001),
      acknowledged: true,
    });
    expect(result).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        principal_id: uuid(5001),
        stages: ['crawl', 'templates'],
        accept_discovered: true,
        include_mutating: true,
        depth: REDTEAM_TOOL_LIMITS.crawlDefaultDepth,
        crawl_max_requests: REDTEAM_TOOL_LIMITS.crawlDefaultRequests,
        profiles: ['cves', 'default-logins'],
        templates_max_requests: REDTEAM_TOOL_LIMITS.templatesDefaultRequests,
      },
    });
    if (result.ok) {
      const parsed = redteamAssessmentInputSchema.safeParse(result.input);
      expect(parsed.success).toBe(true);
      expect(parsed.data?.stages).toEqual(['crawl', 'templates']);
    }
    const activeOnly = validateAssessment(WORKFLOW_ID, {
      ...defaultAssessmentForm(),
      stages: ['active'],
      acknowledged: true,
    });
    expect(activeOnly).toEqual({
      ok: true,
      input: {
        workflow_id: WORKFLOW_ID,
        acknowledged: true,
        stages: ['active'],
        accept_discovered: false,
        include_mutating: false,
        include_timing: true,
        coverage: 'full',
        active_max_requests: REDTEAM_ACTIVE_LIMITS.maxRequests,
      },
    });
  });

  it('refuses an assessment with no stage or no acknowledgement', () => {
    expect(validateAssessment(WORKFLOW_ID, { ...defaultAssessmentForm(), stages: [] })).toEqual({
      ok: false,
      errors: {
        stages: 'Select at least one stage.',
        acknowledged: 'Acknowledge this run before you queue it.',
      },
    });
    expect(validateAssessment(WORKFLOW_ID, defaultAssessmentForm())).toEqual({
      ok: false,
      errors: { acknowledged: 'Acknowledge this run before you queue it.' },
    });
  });

  it('checks template profiles only when the template stage is selected', () => {
    const defaultLogins = {
      ...defaultAssessmentForm(),
      profiles: ['default-logins' as const],
      acknowledged: true,
    };
    expect(validateAssessment(WORKFLOW_ID, defaultLogins)).toEqual({
      ok: false,
      errors: {
        profiles:
          'Default logins sends sign-in requests. Tick Send write methods, or clear Default logins.',
      },
    });
    expect(validateAssessment(WORKFLOW_ID, { ...defaultLogins, include_mutating: true }).ok).toBe(
      true
    );
    // Without the template stage no profile is requested, so the server rule does not apply.
    const withoutTemplates = validateAssessment(WORKFLOW_ID, {
      ...defaultLogins,
      stages: ['crawl', 'active'],
    });
    expect(withoutTemplates.ok).toBe(true);
    if (withoutTemplates.ok) {
      expect(withoutTemplates.input).not.toHaveProperty('profiles');
      expect(withoutTemplates.input).not.toHaveProperty('templates_max_requests');
      expect(redteamAssessmentInputSchema.safeParse(withoutTemplates.input).success).toBe(true);
    }
    expect(validateAssessment(WORKFLOW_ID, { ...defaultLogins, profiles: [] })).toEqual({
      ok: false,
      errors: { profiles: 'Select at least one template profile.' },
    });
    expect(
      validateAssessment(WORKFLOW_ID, { ...defaultLogins, stages: ['crawl'], profiles: [] }).ok
    ).toBe(true);
    // The server holds the same rules, so a form that passes here passes there.
    for (const stages of [['templates'], ['crawl', 'active'], ['active', 'templates']] as const)
      for (const include_mutating of [false, true]) {
        const input = {
          workflow_id: WORKFLOW_ID,
          acknowledged: true,
          stages: [...stages],
          profiles: ['default-logins'],
          include_mutating,
        };
        const form = validateAssessment(WORKFLOW_ID, {
          ...defaultLogins,
          stages: [...stages],
          include_mutating,
        });
        expect(form.ok, `${stages.join('+')} ${include_mutating}`).toBe(
          redteamAssessmentInputSchema.safeParse(input).success
        );
      }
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

  it('names the stages of a queued assessment in order and says that each queues the next', () => {
    const whole = assessmentQueuedSentence(['crawl', 'active', 'templates']);
    expect(whole).toContain('Full assessment: the crawl stage is queued.');
    expect(whole).toContain('The stages run in this order: crawl, active checks, template checks.');
    expect(whole).toContain('Each stage queues the next one when it ends.');
    expect(whole).toContain('not executed work and has no results yet');
    // A note exists only once a stage wrote one, so the sentence does not promise one sooner.
    expect(whole).toContain(
      'The scanner records a note when the assessment finishes or a stage ends it early'
    );
    const two = assessmentQueuedSentence(['active', 'templates']);
    expect(two).toContain('Full assessment: the active checks stage is queued.');
    expect(two).toContain('The stages run in this order: active checks, template checks.');
    const one = assessmentQueuedSentence(['templates']);
    expect(one).toContain('Full assessment: the template checks stage is queued.');
    expect(one).toContain('It is the only stage of this assessment.');
    expect(one).not.toContain('queues the next');
    for (const sentence of [whole, two, one, assessmentQueuedSentence([])])
      expect(sentence).not.toMatch(
        /completed|finished|succeeded|passed|no findings|0 findings|stages are queued/i
      );
  });

  it('explains a refused assessment, and a conflict as a run that holds the first stage', () => {
    expect(assessmentErrorSentence('conflict')).toBe(
      'A run of the first selected stage is already queued or running for this workflow, so the assessment was refused. Nothing was queued. Queue the assessment when that run has finished.'
    );
    expect(assessmentErrorSentence('forbidden')).toContain('Nothing was queued');
    expect(assessmentErrorSentence('invalid_input')).toContain('queued nothing');
    expect(assessmentErrorSentence('not_found')).toContain('Nothing was queued');
    // A lost answer is not a refusal, and a second request would be refused as a conflict.
    expect(assessmentErrorSentence('internal')).toContain('may or may not be queued');
    expect(assessmentErrorSentence('internal')).toContain('Open Jobs to check');
    expect(assessmentErrorSentence('rate_limited')).toBe(queueErrorSentence('rate_limited'));
  });
});

describe('active-testing records', () => {
  it('selects sealed principals and reviewed surfaces', () => {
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
    });
    expect(sealedPrincipals(parsed.principals).map((item) => item.name.text)).toEqual(['user-1']);
    // What the planner tests: reviewed HTTP routes and services, never HEAD or DELETE.
    expect(activeCheckSurfaces(parsed.surfaces).map((item) => item.location.text)).toEqual([
      '/api/ledger/1',
      '/api/ledger/3',
      '/api/ledger/5',
      '/api/ledger/8',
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

  it('picks the newest assessment note and only rows the scanner marked as one', () => {
    const accepted = 'The crawl stage accepted 27 discovered surfaces, as the assessment asked.';
    const ended =
      'The assessment ended at the active stage: The stage failed. The scan job has the reason. The templates stage did not run.';
    const parsed = detail({
      evidence: [
        assessmentNote(1, accepted, '2026-01-03T00:00:00Z'),
        assessmentNote(2, ended, '2026-01-05T00:00:00Z', 'active'),
        assessmentNote(3, 'The assessment finished with the crawl stage.', '2026-01-04T00:00:00Z'),
        // Newer rows that are not assessment notes, whatever their words or other fields say.
        evidence(4, 'The assessment finished with the templates stage.', '2026-01-09T00:00:00Z'),
        evidence(5, 'Synthetic agent draft', '2026-01-09T00:00:00Z', null, '{"role":"hunt"}'),
        evidence(
          6,
          'Synthetic flag as text',
          '2026-01-09T00:00:00Z',
          null,
          '{"assessment":"true"}'
        ),
        evidence(7, 'Synthetic flag off', '2026-01-09T00:00:00Z', null, '{"assessment":false}'),
        evidence(8, 'Synthetic list', '2026-01-09T00:00:00Z', null, '[{"assessment":true}]'),
        evidence(9, 'Synthetic null', '2026-01-09T00:00:00Z', null, 'null'),
        evidence(10, 'Synthetic broken record', '2026-01-09T00:00:00Z', null, '{"assessment":tr'),
        evidence(11, 'Synthetic bare value', '2026-01-09T00:00:00Z', null, 'true'),
      ],
    });
    expect(latestAssessmentNote(parsed.evidence)?.summary.text).toBe(ended);
    expect(latestAssessmentNote([])).toBeNull();
    expect(latestAssessmentNote(parsed.evidence.slice(3))).toBeNull();
    // A note read on an earlier page stays until a later page holds a newer one.
    const known = latestAssessmentNote(parsed.evidence);
    const older = detail({
      evidence: [assessmentNote(12, accepted, '2026-01-02T00:00:00Z')],
    });
    expect(latestAssessmentNote(older.evidence, known)?.summary.text).toBe(ended);
    const newer = detail({
      evidence: [
        assessmentNote(
          13,
          'The assessment finished with the templates stage.',
          '2026-01-06T00:00:00Z',
          'templates'
        ),
      ],
    });
    expect(latestAssessmentNote(newer.evidence, known)?.summary.text).toBe(
      'The assessment finished with the templates stage.'
    );
  });

  it('lets the note about the whole assessment win over a stage note of the same time', () => {
    // One transaction writes both, so they share a time and arrive in either order.
    const at = '2026-01-07T00:00:00.123Z';
    const accepted = assessmentNote(
      1,
      'The crawl stage accepted 3 discovered surfaces, as the assessment asked.',
      at
    );
    const finished = assessmentNote(2, 'The assessment finished with the crawl stage.', at);
    for (const rows of [
      [accepted, finished],
      [finished, accepted],
    ]) {
      const parsed = detail({ evidence: rows });
      expect(latestAssessmentNote(parsed.evidence)?.summary.text).toBe(
        'The assessment finished with the crawl stage.'
      );
    }
    // Across pages too: the stage note can be the first row of the next page.
    const first = detail({ evidence: [finished] });
    const second = detail({ evidence: [accepted] });
    expect(
      latestAssessmentNote(second.evidence, latestAssessmentNote(first.evidence))?.summary.text
    ).toBe('The assessment finished with the crawl stage.');
    // Two stage notes of one time: the later row wins, as for run summaries.
    const skipped = assessmentNote(
      3,
      'The crawl stage could not start. The assessment continues with the active stage.',
      at
    );
    expect(
      latestAssessmentNote(detail({ evidence: [accepted, skipped] }).evidence)?.summary.text
    ).toContain('could not start');
  });
});

describe('candidates that wait for review', () => {
  const page = (numbers: number[], next_cursor: string | null, waiting: number) =>
    redteamCandidateListSchema.parse({
      candidates: numbers.map((n) => finding(n, 'pending', n % 2 === 0 ? uuid(4000 + n) : null)),
      next_cursor,
      waiting,
    });
  const titles = (list: { readonly candidates?: readonly { title: { text: string } }[] }) =>
    (list.candidates ?? []).map((item) => item.title.text);

  it('asks for one page at first and never for more than the operation returns', () => {
    expect(candidateQuery(WORKFLOW_ID, null)).toEqual({
      workflow_id: WORKFLOW_ID,
      limit: CANDIDATE_PAGE_SIZE,
    });
    expect(candidateQuery(WORKFLOW_ID, 'after-50', 120)).toEqual({
      workflow_id: WORKFLOW_ID,
      limit: 120,
      cursor: 'after-50',
    });
    expect(candidateQuery(WORKFLOW_ID, null, 2050).limit).toBe(CANDIDATE_LIMIT_MAX);
    expect(candidateQuery(WORKFLOW_ID, null, 0).limit).toBe(1);
  });

  it('adds each page once and takes the count and the cursor of the newest page', () => {
    const first = candidateMerge(null, page([1, 2], 'after-2', 5));
    expect(titles(first)).toEqual(['Synthetic candidate 1', 'Synthetic candidate 2']);
    expect(first).toMatchObject({ nextCursor: 'after-2', waiting: 5 });
    // A candidate that both pages hold is listed once, and the later count is the truer one.
    const second = candidateMerge(first, page([2, 3, 4], 'after-4', 6));
    expect(titles(second)).toEqual([
      'Synthetic candidate 1',
      'Synthetic candidate 2',
      'Synthetic candidate 3',
      'Synthetic candidate 4',
    ]);
    expect(second).toMatchObject({ nextCursor: 'after-4', waiting: 6 });
    const last = candidateMerge(second, page([5, 6], null, 6));
    expect(last.candidates).toHaveLength(6);
    expect(last.nextCursor).toBeNull();
  });

  it('reads from the start to the depth that was on screen, in answers of at most 200', () => {
    const shallow = candidateMerge(null, page([1, 2], 'after-2', 300));
    expect(candidateNext(WORKFLOW_ID, shallow, 2)).toBeNull();
    expect(candidateNext(WORKFLOW_ID, shallow, 100)).toEqual({
      workflow_id: WORKFLOW_ID,
      limit: 98,
      cursor: 'after-2',
    });
    expect(candidateNext(WORKFLOW_ID, shallow, 300)?.limit).toBe(CANDIDATE_LIMIT_MAX);
    // The queue ended before the depth: there is nothing more to ask for.
    expect(candidateNext(WORKFLOW_ID, candidateMerge(null, page([1], null, 1)), 100)).toBeNull();
  });

  it('removes a decided candidate from the list and the count once, also after a fresh read', () => {
    const read = candidateMerge(null, page([1, 2, 3], 'after-3', 7));
    expect(candidateView(read, {})).toMatchObject({ waiting: 7, more: true });
    const decided = { [uuid(1002)]: true } as const;
    const view = candidateView(read, decided);
    expect(titles({ candidates: view.shown })).toEqual([
      'Synthetic candidate 1',
      'Synthetic candidate 3',
    ]);
    expect(view.waiting).toBe(6);
    // The next read from the start no longer holds the candidate, and the server no longer
    // counts it. The decision of this session must not lower that count again.
    const fresh = candidateMerge(null, page([1, 3, 4], 'after-4', 6));
    expect(candidateView(fresh, decided)).toMatchObject({ waiting: 6, more: true });
    expect(candidateView(fresh, decided).shown).toHaveLength(3);
    // A decision made elsewhere between two pages can leave the count behind the list.
    expect(candidateView(candidateMerge(null, page([1, 2], 'after-2', 1)), {}).waiting).toBe(3);
    // Without a next page the list is the whole queue, whatever an earlier count said.
    const whole = candidateMerge(null, page([1, 2], null, 9));
    expect(candidateView(whole, {})).toMatchObject({ waiting: 2, more: false });
    expect(candidateView(whole, { [uuid(1001)]: true, [uuid(1002)]: true })).toEqual({
      shown: [],
      waiting: 0,
      more: false,
    });
  });

  it('states how many wait and how many the list shows, in the singular and the plural', () => {
    const sentence = (numbers: number[], next: string | null, waiting: number, decided = {}) =>
      candidateCountSentence(
        candidateView(candidateMerge(null, page(numbers, next, waiting)), decided)
      );
    expect(sentence([], null, 0)).toBe('No candidate waits for review.');
    expect(sentence([1], null, 1)).toBe('1 candidate waits for review.');
    expect(sentence([1, 2], null, 2)).toBe('2 candidates wait for review.');
    expect(sentence([1, 2], 'after-2', 56)).toBe(
      '56 candidates wait for review. This list shows the oldest 2.'
    );
    // Every listed candidate is decided and more wait: that is not an empty queue.
    expect(sentence([1], 'after-1', 3, { [uuid(1001)]: true })).toBe(
      '2 candidates wait for review. None of them is listed yet. Select Show more candidates.'
    );
    expect(sentence([1], 'after-1', 2, { [uuid(1001)]: true })).toBe(
      '1 candidate waits for review. None of them is listed yet. Select Show more candidates.'
    );
  });

  it('names the surface and the check class of a candidate, or why it cannot', () => {
    const linked = { ...finding(1, 'pending', uuid(4001)), surface_id: uuid(3001) };
    const candidates = redteamCandidateListSchema.parse({
      candidates: [linked, finding(2, 'pending'), { ...linked, id: uuid(1003) }],
      next_cursor: null,
      waiting: 3,
    }).candidates;
    const [first, unlinked] = candidates;
    const surfaces = detail({ surfaces: [surface(1, 'accepted')] }).surfaces;
    expect(candidateCheckIds(candidates)).toEqual([uuid(4001)]);
    expect(candidateSurfaceLabel(first!, surfaces, false)).toBe('GET /api/ledger/1');
    expect(candidateSurfaceLabel(first!, [], false)).toBe(
      'Linked, but not among the surfaces this panel read'
    );
    expect(candidateSurfaceLabel(first!, null, true)).toBe('Reading surfaces...');
    expect(candidateSurfaceLabel(first!, null, false)).toBe(
      'Linked, but the surfaces were not read'
    );
    expect(candidateSurfaceLabel(unlinked!, null, true)).toBe('None linked');
    expect(candidateCheckLabel(first!, { [uuid(4001)]: 'sqli' }, 'reading')).toBe('sqli');
    expect(candidateCheckLabel(first!, {}, 'reading')).toBe('Reading the check class...');
    expect(candidateCheckLabel(first!, null, 'failed')).toBe(
      'Linked, but the checks were not read'
    );
    expect(candidateCheckLabel(first!, {}, 'read')).toBe(
      'Linked, but not among the checks this panel read'
    );
    expect(candidateCheckLabel(unlinked!, null, 'failed')).toBe('None linked');
  });
});

describe('a page of candidates beside a review decision', () => {
  // A decision takes a candidate out of the server's count when it is committed and out of the
  // list when its answer arrives. A page read around it may count either way, so it is never
  // combined with that decision, in whichever order the two answers arrive.
  const begin = (reviews: CandidateReviews): void => {
    reviews.started += 1;
  };
  const answer = (reviews: CandidateReviews): void => {
    reviews.finished += 1;
  };

  it('is shown when no decision overlaps it', () => {
    const reviews: CandidateReviews = { started: 0, finished: 0 };
    expect(candidatePageUsable(reviews, candidatePageStamp(reviews))).toBe(true);
    // A decision that was answered before the page was asked for is part of what it read.
    begin(reviews);
    answer(reviews);
    expect(candidatePageUsable(reviews, candidatePageStamp(reviews))).toBe(true);
  });

  it('is left out when a decision begins after it was asked for', () => {
    // The page arrives first, while the decision is still unanswered.
    const early: CandidateReviews = { started: 0, finished: 0 };
    const first = candidatePageStamp(early);
    begin(early);
    expect(candidatePageUsable(early, first)).toBe(false);
    // The decision is answered first, then the page arrives.
    const late: CandidateReviews = { started: 0, finished: 0 };
    const second = candidatePageStamp(late);
    begin(late);
    answer(late);
    expect(candidatePageUsable(late, second)).toBe(false);
  });

  it('is left out when it was asked for while a decision was unanswered', () => {
    // The page arrives before the answer of the decision.
    const early: CandidateReviews = { started: 0, finished: 0 };
    begin(early);
    const first = candidatePageStamp(early);
    expect(candidatePageUsable(early, first)).toBe(false);
    // The answer of the decision arrives first.
    const late: CandidateReviews = { started: 0, finished: 0 };
    begin(late);
    const second = candidatePageStamp(late);
    answer(late);
    expect(candidatePageUsable(late, second)).toBe(false);
    // The next page, asked for after that answer, is shown again.
    expect(candidatePageUsable(late, candidatePageStamp(late))).toBe(true);
  });
});

describe('active-testing ledger read', () => {
  const UNWANTED = {
    agent_limit: 1,
    artifact_limit: 1,
    finding_limit: 1,
    check_limit: 1,
  };

  it('asks for the widest page of evidence and surfaces and one row of the lists it ignores', () => {
    expect(ledgerQuery(WORKFLOW_ID, ledgerStart())).toEqual({
      id: WORKFLOW_ID,
      ...UNWANTED,
      evidence_limit: LEDGER_PAGE_SIZE,
      surface_limit: LEDGER_PAGE_SIZE,
    });
  });

  it('finishes after one read when both ledgers fit one page, whatever the findings hold', () => {
    const progress = ledgerMerge(
      ledgerStart(),
      detail({
        // The one row of findings and checks that the answer carries is not read, and a longer
        // findings ledger does not keep the read going: candidates have a list of their own.
        findings: [finding(1, 'pending', uuid(4001))],
        findings_next_cursor: 'findings-2',
        checks: [check(1, 'sqli')],
        checks_next_cursor: 'checks-2',
        surfaces: [surface(1, 'accepted')],
        evidence: [evidence(1, 'Active checks run: 5 requests.', '2026-01-03T00:00:00Z')],
      })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toBeNull();
    const view = ledgerView(progress);
    expect(view.surfaces).toHaveLength(1);
    expect(view.runs.active?.summary.text).toBe('Active checks run: 5 requests.');
    expect(view.assessmentNote).toBeNull();
    expect(view.partial).toEqual({ evidence: false, surfaces: false });
    expect(view).not.toHaveProperty('candidates');
  });

  it('follows each cursor to its end', () => {
    let progress = ledgerMerge(
      ledgerStart(),
      detail({
        evidence: [
          evidence(1, 'Active checks run: old.', '2026-01-03T00:00:00Z'),
          assessmentNote(
            3,
            'The crawl stage accepted 2 discovered surfaces, as the assessment asked.',
            '2026-01-03T00:00:00Z'
          ),
        ],
        evidence_next_cursor: 'evidence-2',
      })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toEqual({
      id: WORKFLOW_ID,
      ...UNWANTED,
      evidence_limit: LEDGER_PAGE_SIZE,
      evidence_cursor: 'evidence-2',
      surface_limit: 1,
    });
    progress = ledgerMerge(
      progress,
      detail({
        // The surface list ended on the first read. Its one-row answer here is not merged.
        surfaces: [surface(9, 'accepted')],
        surfaces_next_cursor: 'ignored',
        evidence: [
          evidence(2, 'Active checks run: new.', '2026-01-08T00:00:00Z'),
          assessmentNote(
            4,
            'The assessment finished with the active stage.',
            '2026-01-08T00:00:00Z',
            'active'
          ),
        ],
      })
    );
    expect(ledgerQuery(WORKFLOW_ID, progress)).toBeNull();
    const view = ledgerView(progress);
    expect(view.surfaces).toEqual([]);
    expect(view.runs.active?.summary.text).toBe('Active checks run: new.');
    // The note on the last evidence page the read reached, not the one on the first page.
    expect(view.assessmentNote?.summary.text).toBe(
      'The assessment finished with the active stage.'
    );
    expect(view.partial).toEqual({ evidence: false, surfaces: false });
  });

  it('stops at the bound and reports each unfinished ledger as partly read', () => {
    let progress = ledgerStart();
    let reads = 0;
    while (ledgerQuery(WORKFLOW_ID, progress) !== null) {
      reads += 1;
      progress = ledgerMerge(
        progress,
        detail({
          evidence_next_cursor: `evidence-${reads}`,
          surfaces_next_cursor: `surfaces-${reads}`,
        })
      );
    }
    expect(reads).toBe(LEDGER_MAX_READS);
    const view = ledgerView(progress);
    expect(view.rowBound).toBe(LEDGER_PAGE_SIZE * LEDGER_MAX_READS);
    expect(view.partial).toEqual({ evidence: true, surfaces: true });
  });
});

describe('check classes of the listed candidates', () => {
  const CHECKS = {
    id: WORKFLOW_ID,
    agent_limit: 1,
    artifact_limit: 1,
    finding_limit: 1,
    evidence_limit: 1,
    surface_limit: 1,
    check_limit: LEDGER_PAGE_SIZE,
  };

  it('reads nothing while no listed candidate names a check', () => {
    expect(checkClassQuery(WORKFLOW_ID, checkClassStart(), [])).toBeNull();
  });

  it('reads check pages until every needed class is known, and goes on when the list grows', () => {
    let progress = checkClassStart();
    expect(checkClassQuery(WORKFLOW_ID, progress, [uuid(4001)])).toEqual(CHECKS);
    progress = checkClassMerge(
      progress,
      detail({ checks: [check(1, 'sqli'), check(2, 'xss')], checks_next_cursor: 'checks-2' })
    );
    expect(progress.classes).toEqual({ [uuid(4001)]: 'sqli', [uuid(4002)]: 'xss' });
    // Every needed class is known, so the long check ledger is not read further.
    expect(checkClassQuery(WORKFLOW_ID, progress, [uuid(4001), uuid(4002)])).toBeNull();
    // Show more lists a candidate whose check is on a later page: the read goes on from there.
    expect(checkClassQuery(WORKFLOW_ID, progress, [uuid(4001), uuid(4005)])).toEqual({
      ...CHECKS,
      check_cursor: 'checks-2',
    });
    progress = checkClassMerge(progress, detail({ checks: [check(5, 'ssti')] }));
    expect(progress.classes[uuid(4005)]).toBe('ssti');
    // The ledger ended. A check that is not in it is not asked for again.
    expect(checkClassQuery(WORKFLOW_ID, progress, [uuid(4009)])).toBeNull();
  });

  it('starts over for a missing class after a refresh and keeps the classes it knows', () => {
    const ended = checkClassMerge(checkClassStart(), detail({ checks: [check(1, 'sqli')] }));
    const restarted = checkClassRestart(ended);
    expect(restarted).toEqual({ reads: 0, cursor: undefined, classes: { [uuid(4001)]: 'sqli' } });
    expect(checkClassQuery(WORKFLOW_ID, restarted, [uuid(4001)])).toBeNull();
    expect(checkClassQuery(WORKFLOW_ID, restarted, [uuid(4001), uuid(4009)])).toEqual(CHECKS);
  });

  it('stops at the bound of the read', () => {
    let progress = checkClassStart();
    let reads = 0;
    while (checkClassQuery(WORKFLOW_ID, progress, [uuid(4999)]) !== null) {
      reads += 1;
      progress = checkClassMerge(
        progress,
        detail({ checks: [check(reads, 'sqli')], checks_next_cursor: `checks-${reads}` })
      );
    }
    expect(reads).toBe(LEDGER_MAX_READS);
    expect(Object.keys(progress.classes)).toHaveLength(LEDGER_MAX_READS);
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

  it('reads an assessment answer as the first job and the stages of the chain', () => {
    const scan_job = {
      id: uuid(7002),
      kind: 'redteam.crawl',
      state: 'queued',
      deduplicated: false,
    };
    const parsed = redteamAssessmentResultSchema.parse({
      workflow,
      scan_job,
      stages: ['crawl', 'templates'],
    });
    expect(parsed.stages).toEqual(['crawl', 'templates']);
    expect(parsed.scan_job.kind).toBe('redteam.crawl');
    expect(redteamAssessmentResultSchema.safeParse({ workflow, scan_job }).success).toBe(false);
    expect(
      redteamAssessmentResultSchema.safeParse({ workflow, scan_job, stages: ['map'] }).success
    ).toBe(false);
  });
});

function renderPanel(
  role: Account['role'],
  parts: { execution_mode?: string; write_acknowledged?: boolean } = {},
  known = true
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
        detail: known ? shown : null,
        busy: false,
        onChanged: () => {},
      })
    )
  );
}

describe('active-testing panel', () => {
  const waiting = (numbers: number[], next_cursor: string | null = null, total = numbers.length) =>
    candidateMerge(
      null,
      redteamCandidateListSchema.parse({
        candidates: numbers.map((n) => ({
          ...finding(n, 'pending', n === 1 ? uuid(4001) : null),
          surface_id: n === 1 ? uuid(3001) : null,
        })),
        next_cursor,
        waiting: total,
      })
    );
  const list: CandidateList = waiting([1]);
  const ledger: LedgerProgress = ledgerMerge(
    ledgerStart(),
    detail({
      surfaces: [surface(1, 'accepted')],
      evidence: [evidence(1, 'Active checks run: 5 requests.', '2026-01-03T00:00:00Z')],
    })
  );
  const checks: CheckClassProgress = checkClassMerge(
    checkClassStart(),
    detail({ checks: [check(1, 'sqli')] })
  );
  const read = { candidates: { data: list }, ledger: { data: ledger }, checks: { data: checks } };

  it('offers the three runs to an administrator of an acknowledged offensive workflow', () => {
    setReads(read);
    const html = renderPanel('admin');
    for (const name of [
      'Run full assessment',
      'Run active checks',
      'Crawl for endpoints',
      'Run template checks',
    ])
      expect(html).toContain(`>${name}</button>`);
    expect(html).not.toContain('cannot be queued on this workflow yet');
    expect(html).not.toContain('Latest full assessment note');
    expect(html).toContain('1 candidate waits for review.');
    expect(html).toContain('Synthetic candidate 1');
    expect(html).toContain('GET /api/ledger/1');
    expect(html).toContain('>sqli</dd>');
    expect(html).toContain('Accept candidate');
    expect(html).toContain('Reject candidate');
    expect(html).not.toContain('>Show more candidates</button>');
    expect(html).toContain('Active checks run: 5 requests.');
    expect(html).toContain('No run summary recorded.');
  });

  it('explains what is missing instead of showing unavailable run buttons', () => {
    setReads(read);
    const html = renderPanel('admin', { execution_mode: 'hybrid', write_acknowledged: false });
    expect(html).toContain('cannot be queued on this workflow yet');
    expect(html).toContain('uses the hybrid execution mode');
    expect(html).toContain('Active testing is not acknowledged on this workflow.');
    for (const name of [
      'Run full assessment',
      'Run active checks',
      'Crawl for endpoints',
      'Run template checks',
    ])
      expect(html).not.toContain(`>${name}</button>`);
    // Review needs triage, not the launch preconditions.
    expect(html).toContain('Accept candidate');
  });

  it('hides queueing from a member and keeps candidate review', () => {
    setReads(read);
    const html = renderPanel('member');
    expect(html).toContain('Only an active administrator can queue');
    expect(html).toContain('You can still review the candidates below.');
    expect(html).not.toContain('cannot be queued on this workflow yet');
    expect(html).not.toContain('>Run active checks</button>');
    expect(html).not.toContain('>Run full assessment</button>');
    expect(html).toContain('Accept candidate');
  });

  it('shows the newest assessment note to every reader, and nothing without one', () => {
    const noted: LedgerProgress = ledgerMerge(
      ledgerStart(),
      detail({
        evidence: [
          assessmentNote(
            1,
            'The crawl stage accepted 27 discovered surfaces, as the assessment asked.',
            '2026-01-03T00:00:00Z'
          ),
          assessmentNote(
            2,
            'The assessment ended at the crawl stage: <b>Synthetic reason</b> The active and templates stages did not run.',
            '2026-01-04T00:00:00Z'
          ),
        ],
      })
    );
    setReads({ ...read, ledger: { data: noted } });
    // A chain that ended because consent was revoked is read on a workflow that offers no run.
    for (const html of [
      renderPanel('admin'),
      renderPanel('admin', { write_acknowledged: false }),
      renderPanel('member'),
    ]) {
      expect(html).toContain('Latest full assessment note:');
      // The note is outside text, so its markup stays text.
      expect(html).toContain(
        'The assessment ended at the crawl stage: &lt;b&gt;Synthetic reason&lt;/b&gt; The active and templates stages did not run.'
      );
      expect(html).not.toContain('accepted 27 discovered surfaces');
      expect(html).toContain('<time dateTime="2026-01-04T00:00:00Z">');
      expect(html).not.toContain('a later note can be missing');
    }
    // The evidence read stopped at its bound: a later note can exist.
    setReads({
      ...read,
      ledger: { data: { ...noted, cursors: { ...noted.cursors, evidence: 'evidence-11' } } },
    });
    expect(renderPanel('admin')).toContain(
      'This panel read the oldest 2000 evidence records, so a later note can be missing.'
    );
    setReads(read);
    expect(renderPanel('admin')).not.toContain('Latest full assessment note');
    setReads({ ...read, ledger: { loading: true } });
    expect(renderPanel('admin')).not.toContain('Latest full assessment note');
  });

  it('offers the review note for a candidate with no linked check', () => {
    setReads({ ...read, candidates: { data: waiting([2]) } });
    const html = renderPanel('member');
    expect(html).toContain('Synthetic candidate 2');
    expect(html).toContain('Review note (optional)');
    expect(html).toContain(`maxLength="${REVIEW_NOTE_MAX}"`);
    expect(html).toContain(
      'Kept in the workflow evidence with your decision when you accept or reject.'
    );
    expect(html).not.toContain('saved as the note of the linked check');
    expect(html).not.toContain('no linked check');
    setReads(read);
    expect(renderPanel('member')).toContain('and saved as the note of the linked check.');
  });

  it('never shows an empty review queue for a read that failed or is still running', () => {
    setReads({ candidates: { loading: true }, ledger: { loading: true } });
    let html = renderPanel('admin');
    expect(html).toContain('Reading candidates...');
    expect(html).toContain('Reading run summaries...');
    expect(html).not.toContain('No candidate waits for review');
    setReads({ candidates: { error: 'internal' }, ledger: { error: 'internal' } });
    html = renderPanel('admin');
    expect(html).toContain('Candidates were not read.');
    expect(html).toContain('Run summaries were not read.');
    expect(html.split('>Retry</button>')).toHaveLength(3);
    expect(html).not.toContain('No candidate waits for review');
    expect(html).not.toContain('No run summary recorded.');
    setReads({ ...read, candidates: { data: waiting([]) } });
    html = renderPanel('admin');
    expect(html).toContain('No candidate waits for review.');
    expect(html).not.toContain('Accept candidate');
  });

  it('lists candidates with their total and a way to the rest, whatever the other reads do', () => {
    // 56 wait and the first page is listed: the count says so and Show more reaches the rest.
    setReads({ ...read, candidates: { data: waiting([1, 2, 3], 'after-3', 56) } });
    let html = renderPanel('member');
    expect(html).toContain('56 candidates wait for review. This list shows the oldest 3.');
    expect(html).toContain('>Show more candidates</button>');
    expect(html.split('>Accept candidate</button>')).toHaveLength(4);
    // The ledger read failed and the class read is running: the rows are there to decide, and
    // only their labels say what is missing. The failed read has its own Retry.
    setReads({
      candidates: { data: list },
      ledger: { error: 'internal' },
      checks: { loading: true },
    });
    html = renderPanel('member');
    expect(html).toContain('1 candidate waits for review.');
    expect(html).toContain('Linked, but the surfaces were not read');
    expect(html).toContain('Reading the check class...');
    expect(html).toContain('>Accept candidate</button>');
    expect(html).toContain('Run summaries were not read.');
    expect(html.split('>Retry</button>')).toHaveLength(2);
    setReads({
      candidates: { data: list },
      ledger: { loading: true },
      checks: { error: 'internal' },
    });
    html = renderPanel('member');
    expect(html).toContain('Reading surfaces...');
    expect(html).toContain('Linked, but the checks were not read');
    // The candidate read failed: the run summaries are still shown.
    setReads({ ...read, candidates: { error: 'internal' } });
    html = renderPanel('member');
    expect(html).toContain('Candidates were not read.');
    expect(html).toContain('Active checks run: 5 requests.');
    expect(html).not.toContain('Accept candidate');
  });

  it('renders nothing before the red-team panel has read the workflow once', () => {
    setReads(read);
    expect(renderPanel('admin', {}, false)).toBe('');
  });
});
