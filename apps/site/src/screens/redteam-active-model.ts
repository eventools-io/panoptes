// Pure helpers for the active-testing panel of an authorized red-team workflow: launch forms
// validated with the bounds of the capability schemas, the reasons a launch is unavailable, the
// site's own sentences for refusals, the paged list of the candidates that wait for review, and
// the bounded read of the ledgers that hold surfaces, run summaries, the notes of a full
// assessment and the classes of checks. Nothing here touches the DOM or the network.
//
// Import the schemas from the leaf module, never from the `@panoptes/core` barrel, so that no
// Node built-in reaches the browser bundle.

import type { z } from 'zod';
import {
  REDTEAM_REVIEW_NOTE_MAX,
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_ASSESSMENT_STAGES,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
  redteamActiveInputSchema,
  redteamAssessmentInputSchema,
  redteamCrawlInputSchema,
  redteamTemplatesInputSchema,
  type RedteamActiveClass,
  type RedteamActiveCoverage,
  type RedteamAssessmentStage,
  type RedteamTemplateProfile,
} from '@panoptes/core/redteam-active';
import { errorSentence } from '../errors.js';
import type { RedteamCandidatePage, RedteamWorkflowDetail } from './redteam-api.js';

export type CandidateItem = RedteamWorkflowDetail['findings'][number];
export type SurfaceItem = RedteamWorkflowDetail['surfaces'][number];
export type EvidenceItem = RedteamWorkflowDetail['evidence'][number];
export type PrincipalItem = RedteamWorkflowDetail['principals'][number];

export type ActiveQueueInput = z.input<typeof redteamActiveInputSchema>;
export type CrawlQueueInput = z.input<typeof redteamCrawlInputSchema>;
export type TemplatesQueueInput = z.input<typeof redteamTemplatesInputSchema>;
export type AssessmentQueueInput = z.input<typeof redteamAssessmentInputSchema>;

/** The three runs the panel can queue, with the evidence summary each one writes when it ends. */
export const ACTIVE_RUNS = {
  active: {
    operation: 'redteam.active_queue',
    name: 'Active checks',
    summaryPrefix: 'Active checks run:',
  },
  crawl: {
    operation: 'redteam.crawl_queue',
    name: 'Crawl',
    summaryPrefix: 'Crawl with katana:',
  },
  templates: {
    operation: 'redteam.templates_queue',
    name: 'Template checks',
    summaryPrefix: 'Template run with nuclei',
  },
} as const;
export type ActiveRunKind = keyof typeof ACTIVE_RUNS;
export const ACTIVE_RUN_KINDS = ['active', 'crawl', 'templates'] as const;

/**
 * The one request that runs the three runs as a chain. It is not a fourth kind of run: each of
 * its stages is a run of the kind with the same name, and writes that run's summary.
 */
export const ASSESSMENT_OPERATION = 'redteam.assessment_queue';

export const ASSESSMENT_STAGE_LABELS: Readonly<Record<RedteamAssessmentStage, string>> = {
  crawl: 'Crawl: the bundled katana crawler finds endpoints',
  active: 'Active checks: the native catalog tests surfaces',
  templates: 'Template checks: bundled nuclei templates request known patterns',
};

/** What a sentence calls each stage of an assessment. */
export const ASSESSMENT_STAGE_WORDS: Readonly<Record<RedteamAssessmentStage, string>> = {
  crawl: 'crawl',
  active: 'active checks',
  templates: 'template checks',
};

/**
 * The depth, coverage and request budgets of an assessment queued from the panel. They are the
 * defaults of the capability schema, stated here so that the dialog can show them and the request
 * can carry them. The budget of the active checks is the largest a run allows, because a chain
 * tests what its crawl found.
 */
export const ASSESSMENT_LIMITS = {
  depth: REDTEAM_TOOL_LIMITS.crawlDefaultDepth,
  crawl_max_requests: REDTEAM_TOOL_LIMITS.crawlDefaultRequests,
  coverage: 'full',
  active_max_requests: REDTEAM_ACTIVE_LIMITS.maxRequests,
  templates_max_requests: REDTEAM_TOOL_LIMITS.templatesDefaultRequests,
} as const;

export const ACTIVE_CLASS_LABELS: Readonly<Record<RedteamActiveClass, string>> = {
  sqli: 'SQL injection (sqli)',
  xss: 'Reflected cross-site scripting (xss)',
  ssti: 'Server-side template injection (ssti)',
  'path-traversal': 'Path traversal (path-traversal)',
  'open-redirect': 'Open redirect (open-redirect)',
  cmdi: 'Command injection (cmdi)',
  ssrf: 'Server-side request forgery (ssrf)',
  exposure: 'Exposure (exposure)',
};

export const TEMPLATE_PROFILE_LABELS: Readonly<Record<RedteamTemplateProfile, string>> = {
  exposures: 'Exposures: files, backups and configuration left readable',
  misconfiguration: 'Misconfiguration: unsafe server and application settings',
  'exposed-panels': 'Exposed panels: sign-in and administration pages',
  technologies: 'Technologies: products and versions the target reveals',
  cves: 'CVEs: published vulnerabilities with a CVE identifier',
  vulnerabilities: 'Vulnerabilities: published weaknesses without a CVE identifier',
  'default-logins': 'Default logins: sign-in requests with vendor default credentials',
  dast: 'DAST: fuzzing of the mapped parameters with upstream payloads, delays included',
};

/** Whether a role holds the triage scope that a candidate review needs. */
export function canReviewCandidates(role: string): boolean {
  return role === 'admin' || role === 'member';
}

export type LaunchBlocker = 'role' | 'mode' | 'acknowledgement' | 'scope';

/**
 * What stops this account from queueing a run on this workflow. The server checks the same facts
 * again on every call; this list only explains a launch that would be refused.
 */
export function launchBlockers(input: {
  isAdmin: boolean;
  executionMode: string;
  writeAcknowledged: boolean;
  includeRules: number;
}): LaunchBlocker[] {
  if (!input.isAdmin) return ['role'];
  const blockers: LaunchBlocker[] = [];
  if (input.executionMode !== 'offensive') blockers.push('mode');
  if (!input.writeAcknowledged) blockers.push('acknowledgement');
  if (input.includeRules === 0) blockers.push('scope');
  return blockers;
}

export function launchBlockerSentence(blocker: LaunchBlocker, executionMode: string): string {
  switch (blocker) {
    case 'role':
      return 'Only an active administrator can queue active checks, a crawl, template checks or a full assessment. Ask an administrator to queue a run.';
    case 'mode':
      return `This workflow uses the ${executionMode} execution mode. Active testing needs the offensive mode. Create a workflow with offensive execution, or change this one with redteam.workflow_update.`;
    case 'acknowledgement':
      return 'Active testing is not acknowledged on this workflow. Select Acknowledge active testing above.';
    case 'scope':
      return 'This workflow has no include scope rule, so no request is authorized. Add one with redteam.workflow_scopes_set.';
  }
}

/** What the panel says after a queue call answered. It never claims that anything ran. */
export function queuedSentence(kind: ActiveRunKind, deduplicated: boolean): string {
  const name = ACTIVE_RUNS[kind].name;
  return deduplicated
    ? `${name}: a run is already queued or in progress for this workflow. No second run was queued.`
    : `${name}: the run is queued. A queued job is not executed work and has no results yet. The scanner service runs it when its red-team engine is enabled. After it ends, select Refresh: the run appears under Latest runs, and anything it found waits for review.`;
}

/** The site's sentence for a refused or failed queue call. The server's own text is never shown. */
export function queueErrorSentence(code: string): string {
  switch (code) {
    case 'forbidden':
      return 'Only an active administrator can queue this run. Nothing was queued.';
    case 'invalid_input':
      return 'The server refused this run and queued nothing. A run needs the offensive execution mode, a recorded active-testing acknowledgement, an include scope rule and, when a principal is selected, a sealed authorization for it. Refresh the workflow and check these.';
    case 'not_found':
      return 'The workflow is no longer available, or a selected surface is not past review. Nothing was queued. Refresh the workflow and try again.';
    case 'internal':
      return 'The request did not complete, so the run may or may not be queued. You can queue it again: a workflow holds one queued or running run of each kind.';
    default:
      return errorSentence(code);
  }
}

/**
 * What the panel says after an assessment was queued. Only the first stage is a job yet, so the
 * later stages are named as what follows, never as queued or run.
 */
export function assessmentQueuedSentence(stages: readonly RedteamAssessmentStage[]): string {
  const names = stages.map((stage) => ASSESSMENT_STAGE_WORDS[stage]);
  const chain =
    names.length > 1
      ? `Full assessment: the ${names[0]} stage is queued. The stages run in this order: ${names.join(', ')}. Each stage queues the next one when it ends.`
      : `Full assessment: the ${names[0] ?? 'first'} stage is queued. It is the only stage of this assessment.`;
  return `${chain} A queued job is not executed work and has no results yet. The scanner service runs it when its red-team engine is enabled. After a stage ends, select Refresh: its run appears under Latest runs, and every weakness it found waits for review. The scanner records a note when the assessment finishes or a stage ends it early, and this panel shows the newest note.`;
}

/** The site's sentence for a refused or failed assessment. The server's own text is never shown. */
export function assessmentErrorSentence(code: string): string {
  switch (code) {
    case 'conflict':
      return 'A run of the first selected stage is already queued or running for this workflow, so the assessment was refused. Nothing was queued. Queue the assessment when that run has finished.';
    case 'forbidden':
      return 'Only an active administrator can queue a full assessment. Nothing was queued.';
    case 'invalid_input':
      return 'The server refused this assessment and queued nothing. An assessment needs the offensive execution mode, a recorded active-testing acknowledgement, an include scope rule, template profiles that the workflow rules allow and, when a principal is selected, a sealed authorization for it. Refresh the workflow and check these.';
    case 'not_found':
      return 'The workflow is no longer available. Nothing was queued. Refresh the workflow and try again.';
    case 'internal':
      return 'The request did not complete, so the assessment may or may not be queued. Open Jobs to check before you queue it again: a second assessment is refused while its first stage is queued or running.';
    default:
      return errorSentence(code);
  }
}

/** The site's sentence for a refused or failed candidate review, apart from a conflict. */
export function reviewErrorSentence(code: string): string {
  switch (code) {
    case 'forbidden':
      return 'Your account cannot review candidates. Ask a workspace administrator for triage access. No decision was saved.';
    case 'not_found':
      return 'This candidate is no longer available. No decision was saved. Refresh the workflow.';
    case 'invalid_input':
      return `The server refused this review. Shorten the note to ${REVIEW_NOTE_MAX} characters or fewer and try again. No decision was saved.`;
    case 'internal':
      return 'The request did not complete, so the decision may or may not be saved. Refresh the workflow before you decide again.';
    default:
      return errorSentence(code);
  }
}

export const REVIEW_NOTE_MAX = REDTEAM_REVIEW_NOTE_MAX;
export const REVIEW_CONFLICT_SENTENCE =
  'Another reviewer already decided this candidate. No decision of yours was saved. The list was refreshed.';

export type FieldErrors<Field extends string> = Partial<Record<Field | 'form', string>>;
export type Validation<Field extends string, Input> =
  { ok: true; input: Input } | { ok: false; errors: FieldErrors<Field> };

const UNACKNOWLEDGED = 'Acknowledge this run before you queue it.';
const UNEXPECTED = 'These options are not valid together. Check the fields and try again.';
const NO_PROFILE = 'Select at least one template profile.';
const DEFAULT_LOGINS_NEED_WRITES =
  'Default logins sends sign-in requests. Tick Send write methods, or clear Default logins.';

/** A whole number within bounds, or null. Signs, decimals, exponents and blanks are refused. */
export function wholeNumber(raw: string, min: number, max: number): number | null {
  const text = raw.trim();
  if (!/^[0-9]{1,9}$/.test(text)) return null;
  const value = Number(text);
  return value >= min && value <= max ? value : null;
}

function rangeSentence(min: number, max: number): string {
  return `Enter a whole number from ${min} to ${max}.`;
}

// The capability schema is the last word: a form that passed the checks above and still fails it
// is never sent.
function confirmed<Field extends string, Input>(
  schema: { safeParse(value: unknown): { success: boolean } },
  input: Input
): Validation<Field, Input> {
  if (schema.safeParse(input).success) return { ok: true, input };
  const errors: FieldErrors<Field> = {};
  errors.form = UNEXPECTED;
  return { ok: false, errors };
}

export interface ActiveChecksForm {
  surface_ids: string[];
  check_classes: RedteamActiveClass[];
  principal_id: string;
  coverage: RedteamActiveCoverage;
  include_mutating: boolean;
  include_timing: boolean;
  recheck: boolean;
  discover: boolean;
  max_requests: string;
  acknowledged: boolean;
}
export type ActiveChecksField = 'surface_ids' | 'check_classes' | 'max_requests' | 'acknowledged';

export function defaultActiveChecksForm(): ActiveChecksForm {
  return {
    surface_ids: [],
    check_classes: [...REDTEAM_ACTIVE_CLASSES],
    principal_id: '',
    coverage: 'full',
    include_mutating: false,
    include_timing: true,
    recheck: false,
    discover: true,
    max_requests: String(REDTEAM_ACTIVE_LIMITS.defaultRequests),
    acknowledged: false,
  };
}

/**
 * The request for a run of the native check catalog. No selected surface means every reviewed
 * surface, and every class selected means the whole catalog, so neither list is sent then.
 */
export function validateActiveChecks(
  workflowId: string,
  form: ActiveChecksForm
): Validation<ActiveChecksField, ActiveQueueInput> {
  const errors: FieldErrors<ActiveChecksField> = {};
  const surfaces = [...new Set(form.surface_ids)];
  if (surfaces.length > REDTEAM_ACTIVE_LIMITS.maxSurfaces)
    errors.surface_ids = `Select at most ${REDTEAM_ACTIVE_LIMITS.maxSurfaces} surfaces, or clear the selection to test every reviewed surface.`;
  const classes = REDTEAM_ACTIVE_CLASSES.filter((name) => form.check_classes.includes(name));
  if (classes.length === 0) errors.check_classes = 'Select at least one check class.';
  const requests = wholeNumber(
    form.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_ACTIVE_LIMITS.maxRequests
  );
  if (requests === null)
    errors.max_requests = rangeSentence(
      REDTEAM_ACTIVE_LIMITS.minRequests,
      REDTEAM_ACTIVE_LIMITS.maxRequests
    );
  if (!form.acknowledged) errors.acknowledged = UNACKNOWLEDGED;
  if (requests === null || Object.keys(errors).length > 0) return { ok: false, errors };
  return confirmed(redteamActiveInputSchema, {
    workflow_id: workflowId,
    acknowledged: true,
    ...(surfaces.length > 0 ? { surface_ids: surfaces } : {}),
    ...(classes.length < REDTEAM_ACTIVE_CLASSES.length ? { check_classes: classes } : {}),
    ...(form.principal_id ? { principal_id: form.principal_id } : {}),
    coverage: form.coverage,
    include_mutating: form.include_mutating,
    include_timing: form.include_timing,
    recheck: form.recheck,
    discover: form.discover,
    max_requests: requests,
  });
}

export interface CrawlForm {
  principal_id: string;
  depth: string;
  max_requests: string;
  acknowledged: boolean;
}
export type CrawlField = 'depth' | 'max_requests' | 'acknowledged';

export function defaultCrawlForm(): CrawlForm {
  return {
    principal_id: '',
    depth: String(REDTEAM_TOOL_LIMITS.crawlDefaultDepth),
    max_requests: String(REDTEAM_TOOL_LIMITS.crawlDefaultRequests),
    acknowledged: false,
  };
}

export function validateCrawl(
  workflowId: string,
  form: CrawlForm
): Validation<CrawlField, CrawlQueueInput> {
  const errors: FieldErrors<CrawlField> = {};
  const depth = wholeNumber(form.depth, 1, REDTEAM_TOOL_LIMITS.crawlMaxDepth);
  if (depth === null) errors.depth = rangeSentence(1, REDTEAM_TOOL_LIMITS.crawlMaxDepth);
  const requests = wholeNumber(
    form.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_TOOL_LIMITS.crawlMaxRequests
  );
  if (requests === null)
    errors.max_requests = rangeSentence(
      REDTEAM_ACTIVE_LIMITS.minRequests,
      REDTEAM_TOOL_LIMITS.crawlMaxRequests
    );
  if (!form.acknowledged) errors.acknowledged = UNACKNOWLEDGED;
  if (depth === null || requests === null || Object.keys(errors).length > 0)
    return { ok: false, errors };
  return confirmed(redteamCrawlInputSchema, {
    workflow_id: workflowId,
    acknowledged: true,
    ...(form.principal_id ? { principal_id: form.principal_id } : {}),
    depth,
    max_requests: requests,
  });
}

export interface TemplatesForm {
  principal_id: string;
  profiles: RedteamTemplateProfile[];
  include_mutating: boolean;
  max_requests: string;
  acknowledged: boolean;
}
export type TemplatesField = 'profiles' | 'max_requests' | 'acknowledged';

export function defaultTemplatesForm(): TemplatesForm {
  return {
    principal_id: '',
    profiles: ['exposures', 'misconfiguration'],
    include_mutating: false,
    max_requests: String(REDTEAM_TOOL_LIMITS.templatesDefaultRequests),
    acknowledged: false,
  };
}

export function validateTemplates(
  workflowId: string,
  form: TemplatesForm
): Validation<TemplatesField, TemplatesQueueInput> {
  const errors: FieldErrors<TemplatesField> = {};
  const profiles = REDTEAM_TEMPLATE_PROFILES.filter((name) => form.profiles.includes(name));
  if (profiles.length === 0) errors.profiles = NO_PROFILE;
  else if (profiles.includes('default-logins') && !form.include_mutating)
    errors.profiles = DEFAULT_LOGINS_NEED_WRITES;
  const requests = wholeNumber(
    form.max_requests,
    REDTEAM_ACTIVE_LIMITS.minRequests,
    REDTEAM_TOOL_LIMITS.templatesMaxRequests
  );
  if (requests === null)
    errors.max_requests = rangeSentence(
      REDTEAM_ACTIVE_LIMITS.minRequests,
      REDTEAM_TOOL_LIMITS.templatesMaxRequests
    );
  if (!form.acknowledged) errors.acknowledged = UNACKNOWLEDGED;
  if (requests === null || Object.keys(errors).length > 0) return { ok: false, errors };
  return confirmed(redteamTemplatesInputSchema, {
    workflow_id: workflowId,
    acknowledged: true,
    ...(form.principal_id ? { principal_id: form.principal_id } : {}),
    profiles,
    include_mutating: form.include_mutating,
    max_requests: requests,
  });
}

export interface AssessmentForm {
  stages: RedteamAssessmentStage[];
  accept_discovered: boolean;
  include_mutating: boolean;
  /** Whether the active stage may send delay payloads. Sent only with that stage. */
  include_timing: boolean;
  profiles: RedteamTemplateProfile[];
  principal_id: string;
  acknowledged: boolean;
}
export type AssessmentField = 'stages' | 'profiles' | 'acknowledged';

export function defaultAssessmentForm(): AssessmentForm {
  return {
    stages: [...REDTEAM_ASSESSMENT_STAGES],
    accept_discovered: false,
    include_mutating: false,
    include_timing: true,
    profiles: ['exposures', 'misconfiguration', 'dast'],
    principal_id: '',
    acknowledged: false,
  };
}

/**
 * The request for a full assessment. Stages go out in the fixed order of the chain, each once,
 * whatever order they were selected in. The options of a stage that was left out are neither
 * checked nor sent: template profiles count only with the template stage, so Default logins
 * needs write methods only then.
 */
export function validateAssessment(
  workflowId: string,
  form: AssessmentForm
): Validation<AssessmentField, AssessmentQueueInput> {
  const errors: FieldErrors<AssessmentField> = {};
  const stages = REDTEAM_ASSESSMENT_STAGES.filter((stage) => form.stages.includes(stage));
  if (stages.length === 0) errors.stages = 'Select at least one stage.';
  const templates = stages.includes('templates');
  const profiles = REDTEAM_TEMPLATE_PROFILES.filter((name) => form.profiles.includes(name));
  if (templates && profiles.length === 0) errors.profiles = NO_PROFILE;
  else if (templates && profiles.includes('default-logins') && !form.include_mutating)
    errors.profiles = DEFAULT_LOGINS_NEED_WRITES;
  if (!form.acknowledged) errors.acknowledged = UNACKNOWLEDGED;
  if (Object.keys(errors).length > 0) return { ok: false, errors };
  return confirmed(redteamAssessmentInputSchema, {
    workflow_id: workflowId,
    acknowledged: true,
    ...(form.principal_id ? { principal_id: form.principal_id } : {}),
    stages,
    accept_discovered: form.accept_discovered,
    include_mutating: form.include_mutating,
    ...(stages.includes('crawl')
      ? {
          depth: ASSESSMENT_LIMITS.depth,
          crawl_max_requests: ASSESSMENT_LIMITS.crawl_max_requests,
        }
      : {}),
    ...(stages.includes('active')
      ? {
          include_timing: form.include_timing,
          coverage: ASSESSMENT_LIMITS.coverage,
          active_max_requests: ASSESSMENT_LIMITS.active_max_requests,
        }
      : {}),
    ...(templates
      ? { profiles, templates_max_requests: ASSESSMENT_LIMITS.templates_max_requests }
      : {}),
  });
}

/** Principals a run can act as: only those that hold a sealed authorization. */
export function sealedPrincipals(principals: readonly PrincipalItem[]): PrincipalItem[] {
  return principals.filter((principal) => principal.authorization_masked !== null);
}

/**
 * Surfaces a run of the check catalog can be limited to. The server refuses pending and rejected
 * surfaces, and the planner tests only HTTP routes, and services for exposure, and never a HEAD
 * or DELETE surface, so the others are not offered.
 */
export function activeCheckSurfaces(surfaces: readonly SurfaceItem[]): SurfaceItem[] {
  return surfaces.filter(
    (surface) =>
      surface.review_status !== 'pending' &&
      surface.review_status !== 'rejected' &&
      (surface.kind === 'route' || surface.kind === 'service') &&
      surface.method !== 'HEAD' &&
      surface.method !== 'DELETE'
  );
}

/** The operation that lists the candidates of a workflow that still wait for review. */
export const CANDIDATE_OPERATION = 'redteam.candidate_list';
/** Candidates the list shows at first and adds with each further page. */
export const CANDIDATE_PAGE_SIZE = 50;
/** The most candidates the operation returns in one answer. */
export const CANDIDATE_LIMIT_MAX = 200;

/**
 * The candidates that wait for review, as far as the panel has read them. The operation lists
 * only candidates nobody has decided, oldest first, so the list is never cut off by findings
 * that are already decided, however many a workflow holds.
 */
export interface CandidateList {
  readonly candidates: readonly CandidateItem[];
  /** Where the next page starts, or null when every waiting candidate is listed. */
  readonly nextCursor: string | null;
  /** How many candidates waited in all when the newest page was read. */
  readonly waiting: number;
}

/** The input for one page of the list: at most `want` candidates after the cursor. */
export function candidateQuery(
  workflowId: string,
  cursor: string | null,
  want: number = CANDIDATE_PAGE_SIZE
): { workflow_id: string; limit: number; cursor?: string } {
  return {
    workflow_id: workflowId,
    limit: Math.min(Math.max(Math.trunc(want), 1), CANDIDATE_LIMIT_MAX),
    ...(cursor === null ? {} : { cursor }),
  };
}

/**
 * Adds a page to the list. A candidate that the list already holds is not added again, and the
 * count and the cursor are those of the page, which is the newer answer.
 */
export function candidateMerge(
  list: CandidateList | null,
  page: RedteamCandidatePage
): CandidateList {
  const held = list?.candidates ?? [];
  const known = new Set(held.map((candidate) => candidate.id));
  return {
    candidates: [...held, ...page.candidates.filter((candidate) => !known.has(candidate.id))],
    nextCursor: page.next_cursor,
    waiting: page.waiting,
  };
}

/**
 * The next read of a list that is read from its start until it holds `depth` candidates, or null
 * when it holds that many or there are no more. A refresh reads to the depth that was on screen,
 * so the rows a reviewer reached with Show more stay in the list.
 */
export function candidateNext(
  workflowId: string,
  list: CandidateList,
  depth: number
): ReturnType<typeof candidateQuery> | null {
  const missing = depth - list.candidates.length;
  return list.nextCursor === null || missing <= 0
    ? null
    : candidateQuery(workflowId, list.nextCursor, missing);
}

/**
 * The review decisions of a session, counted when the request begins and when it is answered,
 * whatever the answer. Between the two the server may or may not have committed the decision.
 */
export interface CandidateReviews {
  started: number;
  finished: number;
}

/**
 * What a page of candidates remembers of the decisions when it is asked for, or null when a
 * decision is unanswered at that moment.
 */
export function candidatePageStamp(reviews: Readonly<CandidateReviews>): number | null {
  return reviews.started === reviews.finished ? reviews.started : null;
}

/**
 * Whether a page that arrives now may be added to the list. A decision takes its candidate out
 * of the server's count when it is committed and out of the list when its answer arrives. A
 * page that overlaps a decision may count either way, and the list may or may not hold the row
 * still, so the two would not add up: such a page is left out, in whichever order the answers
 * arrive. The read from the start that follows a decision reads the page again.
 */
export function candidatePageUsable(
  reviews: Readonly<CandidateReviews>,
  stamp: number | null
): boolean {
  return stamp !== null && reviews.started === stamp;
}

export interface CandidateView {
  /** The listed candidates that this session has not decided. */
  readonly shown: readonly CandidateItem[];
  /** How many candidates wait in all, after the decisions of this session. */
  readonly waiting: number;
  /** True when the list does not hold every waiting candidate yet. */
  readonly more: boolean;
}

/**
 * What the panel shows of the list. A candidate that this session decided, or learned that
 * someone else decided, leaves the list and the count at once. The count drops once for each:
 * a later read no longer holds the candidate, and its count no longer includes it.
 */
export function candidateView(
  list: CandidateList,
  settled: Readonly<Record<string, true>>
): CandidateView {
  const shown = list.candidates.filter((candidate) => settled[candidate.id] === undefined);
  const more = list.nextCursor !== null;
  // Without a next page the list is the whole queue. With one, at least one more candidate waits.
  const waiting = more
    ? Math.max(list.waiting - (list.candidates.length - shown.length), shown.length + 1)
    : shown.length;
  return { shown, waiting, more };
}

/** How many candidates wait, and how many of them the list shows. */
export function candidateCountSentence(view: CandidateView): string {
  if (view.waiting === 0) return 'No candidate waits for review.';
  const all =
    view.waiting === 1
      ? '1 candidate waits for review.'
      : `${view.waiting} candidates wait for review.`;
  if (!view.more) return all;
  return view.shown.length === 0
    ? `${all} None of them is listed yet. Select Show more candidates.`
    : `${all} This list shows the oldest ${view.shown.length}.`;
}

export const MORE_CANDIDATES_FAILED =
  'The next candidates were not read. The list is unchanged. Select Show more candidates to try again.';

/** The checks whose class the list needs, each once, in a stable order. */
export function candidateCheckIds(candidates: readonly CandidateItem[]): string[] {
  return [
    ...new Set(
      candidates.flatMap((candidate) => (candidate.check_id === null ? [] : [candidate.check_id]))
    ),
  ].sort();
}

/** The surface a candidate is linked to, in words. `surfaces` is null while they are unread. */
export function candidateSurfaceLabel(
  candidate: CandidateItem,
  surfaces: readonly SurfaceItem[] | null,
  reading: boolean
): string {
  if (candidate.surface_id === null) return 'None linked';
  if (surfaces === null)
    return reading ? 'Reading surfaces...' : 'Linked, but the surfaces were not read';
  const surface = surfaces.find((item) => item.id === candidate.surface_id);
  return surface === undefined
    ? 'Linked, but not among the surfaces this panel read'
    : `${surface.method ?? surface.kind} ${surface.location.text}`;
}

/** The class of the check a candidate is linked to, in words. */
export function candidateCheckLabel(
  candidate: CandidateItem,
  classes: Readonly<Record<string, string>> | null,
  state: 'reading' | 'failed' | 'read'
): string {
  if (candidate.check_id === null) return 'None linked';
  const known = classes !== null && Object.hasOwn(classes, candidate.check_id);
  if (known) return classes[candidate.check_id] ?? '';
  if (state === 'reading') return 'Reading the check class...';
  return state === 'failed'
    ? 'Linked, but the checks were not read'
    : 'Linked, but not among the checks this panel read';
}

export type LatestRuns = Readonly<Record<ActiveRunKind, EvidenceItem | null>>;
export const NO_RUNS: LatestRuns = { active: null, crawl: null, templates: null };

/**
 * The newest run summary of each kind. A run summary is an evidence row that belongs to no check
 * and starts with the words that run writes.
 */
export function latestRuns(
  evidence: readonly EvidenceItem[],
  known: LatestRuns = NO_RUNS
): LatestRuns {
  const runs: Record<ActiveRunKind, EvidenceItem | null> = { ...known };
  for (const item of evidence) {
    if (item.check_id !== null) continue;
    const kind = ACTIVE_RUN_KINDS.find((name) =>
      item.summary.text.startsWith(ACTIVE_RUNS[name].summaryPrefix)
    );
    if (kind === undefined) continue;
    const current = runs[kind];
    if (current === null || Date.parse(item.created_at) >= Date.parse(current.created_at))
      runs[kind] = item;
  }
  return runs;
}

/** Whether the scanner wrote this evidence row as a note of a full assessment. */
function isAssessmentNote(item: EvidenceItem): boolean {
  // The detail carries the request record as JSON text. A row without one is not a note.
  try {
    const meta: unknown = JSON.parse(item.request_meta.text);
    return (
      typeof meta === 'object' &&
      meta !== null &&
      (meta as { assessment?: unknown }).assessment === true
    );
  } catch {
    return false;
  }
}

// A stage that accepts surfaces and then finishes or ends the chain writes both notes in one
// transaction, so they carry one time and arrive in no fixed order. The note about the assessment
// as a whole says where it stands, so it is the later of the two.
function closesAssessment(item: EvidenceItem): boolean {
  return item.summary.text.startsWith('The assessment ');
}

/**
 * The newest note that a full assessment left in the workflow evidence, or the known one when the
 * evidence holds no newer note. A note says which surfaces a stage accepted, that the assessment
 * finished, or where and why it ended early.
 */
export function latestAssessmentNote(
  evidence: readonly EvidenceItem[],
  known: EvidenceItem | null = null
): EvidenceItem | null {
  let latest = known;
  for (const item of evidence) {
    if (!isAssessmentNote(item)) continue;
    if (latest === null) {
      latest = item;
      continue;
    }
    const age = Date.parse(item.created_at) - Date.parse(latest.created_at);
    if (age > 0 || (age === 0 && (closesAssessment(item) || !closesAssessment(latest))))
      latest = item;
  }
  return latest;
}

// The workflow detail returns every ledger oldest first, a page at a time. The newest run summary
// and the newest assessment note are therefore on the last pages, so the panel follows the
// cursors of the evidence and surface ledgers to the end instead of reading the page the screen
// happens to show. The read is bounded: a ledger longer than the bound is reported as partly
// read, never as complete. Candidates are not read here: they have a list of their own.
export const LEDGER_PAGE_SIZE = 200;
export const LEDGER_MAX_READS = 10;

const LEDGER_LISTS = ['evidence', 'surface'] as const;
type LedgerList = (typeof LEDGER_LISTS)[number];
/** Undefined before the first read, a cursor while more rows follow, null at the end. */
type LedgerCursor = string | null | undefined;

// An omitted limit means the server's widest page, so a list that a read does not want asks for
// one row.
const UNWANTED = {
  agent_limit: 1,
  artifact_limit: 1,
  finding_limit: 1,
  evidence_limit: 1,
  surface_limit: 1,
  check_limit: 1,
} as const;

export interface LedgerProgress {
  readonly reads: number;
  readonly cursors: Readonly<Record<LedgerList, LedgerCursor>>;
  readonly surfaces: readonly SurfaceItem[];
  readonly runs: LatestRuns;
  readonly assessmentNote: EvidenceItem | null;
}

export function ledgerStart(): LedgerProgress {
  return {
    reads: 0,
    cursors: { evidence: undefined, surface: undefined },
    surfaces: [],
    runs: NO_RUNS,
    assessmentNote: null,
  };
}

function wanted(progress: LedgerProgress): Record<LedgerList, boolean> {
  return {
    evidence: progress.cursors.evidence !== null,
    surface: progress.cursors.surface !== null,
  };
}

/** The next `redteam.workflow_get` input, or null when the read is complete or at its bound. */
export function ledgerQuery(
  workflowId: string,
  progress: LedgerProgress
): Record<string, string | number> | null {
  const want = wanted(progress);
  if (progress.reads >= LEDGER_MAX_READS || !LEDGER_LISTS.some((list) => want[list])) return null;
  const query: Record<string, string | number> = { id: workflowId, ...UNWANTED };
  for (const list of LEDGER_LISTS) {
    const cursor = progress.cursors[list];
    if (!want[list]) continue;
    query[`${list}_limit`] = LEDGER_PAGE_SIZE;
    if (typeof cursor === 'string') query[`${list}_cursor`] = cursor;
  }
  return query;
}

/** Adds the answer to the query that `ledgerQuery` built from the same progress. */
export function ledgerMerge(progress: LedgerProgress, page: RedteamWorkflowDetail): LedgerProgress {
  const want = wanted(progress);
  return {
    reads: progress.reads + 1,
    cursors: {
      evidence: want.evidence ? page.evidence_next_cursor : progress.cursors.evidence,
      surface: want.surface ? page.surfaces_next_cursor : progress.cursors.surface,
    },
    surfaces: want.surface ? [...progress.surfaces, ...page.surfaces] : progress.surfaces,
    runs: want.evidence ? latestRuns(page.evidence, progress.runs) : progress.runs,
    assessmentNote: want.evidence
      ? latestAssessmentNote(page.evidence, progress.assessmentNote)
      : progress.assessmentNote,
  };
}

export interface ActiveLedger {
  readonly surfaces: readonly SurfaceItem[];
  readonly runs: LatestRuns;
  /** The newest note of a full assessment, or null when the evidence read holds none. */
  readonly assessmentNote: EvidenceItem | null;
  /** True for a ledger the bounded read did not reach the end of. */
  readonly partial: Readonly<Record<'evidence' | 'surfaces', boolean>>;
  /** Rows of one ledger the bounded read covers at most. */
  readonly rowBound: number;
}

export function ledgerView(progress: LedgerProgress): ActiveLedger {
  return {
    surfaces: progress.surfaces,
    runs: progress.runs,
    assessmentNote: progress.assessmentNote,
    partial: {
      evidence: progress.cursors.evidence !== null,
      surfaces: progress.cursors.surface !== null,
    },
    rowBound: LEDGER_PAGE_SIZE * LEDGER_MAX_READS,
  };
}

// A candidate names its check by ID, and the class of that check is in the check ledger. Checks
// can far outnumber every other ledger and serve here only to name a class, so they are read on
// demand: pages are read until the class of every listed candidate is known, and the read goes on
// from where it stopped when the list grows. The read has the same bound as the other ledgers.
export interface CheckClassProgress {
  readonly reads: number;
  readonly cursor: LedgerCursor;
  /** The class of every check read so far, by check ID. */
  readonly classes: Readonly<Record<string, string>>;
}

export function checkClassStart(): CheckClassProgress {
  return { reads: 0, cursor: undefined, classes: {} };
}

/** Reads the check ledger from its start again for what is still missing. Known classes stay. */
export function checkClassRestart(progress: CheckClassProgress): CheckClassProgress {
  return { reads: 0, cursor: undefined, classes: progress.classes };
}

/**
 * The next `redteam.workflow_get` input of the class read, or null when every needed class is
 * known, the check ledger is at its end, or the read is at its bound.
 */
export function checkClassQuery(
  workflowId: string,
  progress: CheckClassProgress,
  checkIds: readonly string[]
): Record<string, string | number> | null {
  if (
    progress.reads >= LEDGER_MAX_READS ||
    progress.cursor === null ||
    checkIds.every((id) => Object.hasOwn(progress.classes, id))
  )
    return null;
  return {
    id: workflowId,
    ...UNWANTED,
    check_limit: LEDGER_PAGE_SIZE,
    ...(typeof progress.cursor === 'string' ? { check_cursor: progress.cursor } : {}),
  };
}

/** Adds the answer to the query that `checkClassQuery` built from the same progress. */
export function checkClassMerge(
  progress: CheckClassProgress,
  page: RedteamWorkflowDetail
): CheckClassProgress {
  return {
    reads: progress.reads + 1,
    cursor: page.checks_next_cursor,
    classes: {
      ...progress.classes,
      ...Object.fromEntries(page.checks.map((check) => [check.id, check.check_class])),
    },
  };
}
