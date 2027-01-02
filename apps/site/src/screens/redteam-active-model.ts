// Pure helpers for the active-testing panel of an authorized red-team workflow: launch forms
// validated with the bounds of the capability schemas, the reasons a launch is unavailable, the
// site's own sentences for refusals, and the bounded read of the ledgers that hold candidates,
// surfaces and run summaries. Nothing here touches the DOM or the network.
//
// Import the schemas from the leaf module, never from the `@panoptes/core` barrel, so that no
// Node built-in reaches the browser bundle.

import type { z } from 'zod';
import {
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TOOL_LIMITS,
  redteamActiveInputSchema,
  redteamCrawlInputSchema,
  redteamTemplatesInputSchema,
  type RedteamActiveClass,
  type RedteamActiveCoverage,
  type RedteamTemplateProfile,
} from '@panoptes/core/redteam-active';
import { errorSentence } from '../errors.js';
import type { RedteamWorkflowDetail } from './redteam-api.js';

export type CandidateItem = RedteamWorkflowDetail['findings'][number];
export type SurfaceItem = RedteamWorkflowDetail['surfaces'][number];
export type EvidenceItem = RedteamWorkflowDetail['evidence'][number];
export type PrincipalItem = RedteamWorkflowDetail['principals'][number];

export type ActiveQueueInput = z.input<typeof redteamActiveInputSchema>;
export type CrawlQueueInput = z.input<typeof redteamCrawlInputSchema>;
export type TemplatesQueueInput = z.input<typeof redteamTemplatesInputSchema>;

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

export const ACTIVE_CLASS_LABELS: Readonly<Record<RedteamActiveClass, string>> = {
  sqli: 'SQL injection (sqli)',
  xss: 'Reflected cross-site scripting (xss)',
  ssti: 'Server-side template injection (ssti)',
  'path-traversal': 'Path traversal (path-traversal)',
  'open-redirect': 'Open redirect (open-redirect)',
  cmdi: 'Command injection (cmdi)',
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
  dast: 'DAST: fuzzing of the parameters the target accepts',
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
      return 'Only an active administrator can queue active checks, a crawl or template checks. Ask an administrator to queue a run.';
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

/** The site's sentence for a refused or failed candidate review, apart from a conflict. */
export function reviewErrorSentence(code: string): string {
  switch (code) {
    case 'forbidden':
      return 'Your account cannot review candidates. Ask a workspace administrator for triage access. No decision was saved.';
    case 'not_found':
      return 'This candidate is no longer available. No decision was saved. Refresh the workflow.';
    case 'invalid_input':
      return 'The server refused this review. Shorten the note to 10000 characters or fewer and try again. No decision was saved.';
    case 'internal':
      return 'The request did not complete, so the decision may or may not be saved. Refresh the workflow before you decide again.';
    default:
      return errorSentence(code);
  }
}

export const REVIEW_NOTE_MAX = 10_000;
export const REVIEW_CONFLICT_SENTENCE =
  'Another reviewer already decided this candidate. No decision of yours was saved. The list was refreshed.';

export type FieldErrors<Field extends string> = Partial<Record<Field | 'form', string>>;
export type Validation<Field extends string, Input> =
  { ok: true; input: Input } | { ok: false; errors: FieldErrors<Field> };

const UNACKNOWLEDGED = 'Acknowledge this run before you queue it.';
const UNEXPECTED = 'These options are not valid together. Check the fields and try again.';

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
  if (profiles.length === 0) errors.profiles = 'Select at least one template profile.';
  else if (profiles.includes('default-logins') && !form.include_mutating)
    errors.profiles =
      'Default logins sends sign-in requests. Tick Send write methods, or clear Default logins.';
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

/** Red-team findings that a run recorded and no reviewer has decided. */
export function pendingCandidates(findings: readonly CandidateItem[]): CandidateItem[] {
  return findings.filter((finding) => finding.review_status === 'pending');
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

// The workflow detail returns every ledger oldest first, a page at a time. The newest run summary
// and the newest candidates are therefore on the last pages, so the panel follows the cursors to
// the end instead of reading the page the screen happens to show. The read is bounded: a ledger
// longer than the bound is reported as partly read, never as complete.
export const LEDGER_PAGE_SIZE = 200;
export const LEDGER_MAX_READS = 10;

const LEDGER_LISTS = ['finding', 'evidence', 'surface', 'check'] as const;
type LedgerList = (typeof LEDGER_LISTS)[number];
/** Undefined before the first read, a cursor while more rows follow, null at the end. */
type LedgerCursor = string | null | undefined;

export interface LedgerProgress {
  readonly reads: number;
  readonly cursors: Readonly<Record<LedgerList, LedgerCursor>>;
  readonly candidates: readonly CandidateItem[];
  readonly surfaces: readonly SurfaceItem[];
  /** The class of every check read so far, by check ID. */
  readonly checkClasses: Readonly<Record<string, string>>;
  readonly runs: LatestRuns;
}

export function ledgerStart(): LedgerProgress {
  return {
    reads: 0,
    cursors: { finding: undefined, evidence: undefined, surface: undefined, check: undefined },
    candidates: [],
    surfaces: [],
    checkClasses: {},
    runs: NO_RUNS,
  };
}

function checkClassMissing(progress: LedgerProgress): boolean {
  return progress.candidates.some(
    (candidate) =>
      candidate.check_id !== null && !Object.hasOwn(progress.checkClasses, candidate.check_id)
  );
}

// Findings, evidence and surfaces are read to the end. Checks can far outnumber them and serve
// only to name the class of a candidate, so their read stops once every candidate has its class.
function wanted(progress: LedgerProgress): Record<LedgerList, boolean> {
  const { finding, evidence, surface, check } = progress.cursors;
  return {
    finding: finding !== null,
    evidence: evidence !== null,
    surface: surface !== null,
    check:
      check !== null && (check === undefined || finding !== null || checkClassMissing(progress)),
  };
}

/** The next `redteam.workflow_get` input, or null when the read is complete or at its bound. */
export function ledgerQuery(
  workflowId: string,
  progress: LedgerProgress
): Record<string, string | number> | null {
  const want = wanted(progress);
  if (progress.reads >= LEDGER_MAX_READS || !LEDGER_LISTS.some((list) => want[list])) return null;
  // An omitted limit means the server's widest page, so a list that is not wanted asks for one row.
  const query: Record<string, string | number> = {
    id: workflowId,
    agent_limit: 1,
    artifact_limit: 1,
  };
  for (const list of LEDGER_LISTS) {
    const cursor = progress.cursors[list];
    query[`${list}_limit`] = want[list] ? LEDGER_PAGE_SIZE : 1;
    if (want[list] && typeof cursor === 'string') query[`${list}_cursor`] = cursor;
  }
  return query;
}

/** Adds the answer to the query that `ledgerQuery` built from the same progress. */
export function ledgerMerge(progress: LedgerProgress, page: RedteamWorkflowDetail): LedgerProgress {
  const want = wanted(progress);
  return {
    reads: progress.reads + 1,
    cursors: {
      finding: want.finding ? page.findings_next_cursor : progress.cursors.finding,
      evidence: want.evidence ? page.evidence_next_cursor : progress.cursors.evidence,
      surface: want.surface ? page.surfaces_next_cursor : progress.cursors.surface,
      check: want.check ? page.checks_next_cursor : progress.cursors.check,
    },
    candidates: want.finding
      ? [...progress.candidates, ...pendingCandidates(page.findings)]
      : progress.candidates,
    surfaces: want.surface ? [...progress.surfaces, ...page.surfaces] : progress.surfaces,
    checkClasses: want.check
      ? {
          ...progress.checkClasses,
          ...Object.fromEntries(page.checks.map((check) => [check.id, check.check_class])),
        }
      : progress.checkClasses,
    runs: want.evidence ? latestRuns(page.evidence, progress.runs) : progress.runs,
  };
}

export interface ActiveLedger {
  readonly candidates: readonly CandidateItem[];
  readonly surfaces: readonly SurfaceItem[];
  readonly checkClasses: Readonly<Record<string, string>>;
  readonly runs: LatestRuns;
  /** True for a ledger the bounded read did not reach the end of. */
  readonly partial: Readonly<Record<'findings' | 'evidence' | 'surfaces' | 'checks', boolean>>;
  /** Rows of one ledger the bounded read covers at most. */
  readonly rowBound: number;
}

export function ledgerView(progress: LedgerProgress): ActiveLedger {
  return {
    candidates: progress.candidates,
    surfaces: progress.surfaces,
    checkClasses: progress.checkClasses,
    runs: progress.runs,
    partial: {
      findings: progress.cursors.finding !== null,
      evidence: progress.cursors.evidence !== null,
      surfaces: progress.cursors.surface !== null,
      checks: progress.cursors.check !== null && checkClassMissing(progress),
    },
    rowBound: LEDGER_PAGE_SIZE * LEDGER_MAX_READS,
  };
}
