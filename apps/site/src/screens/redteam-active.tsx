// Active testing for an authorized red-team workflow, mounted by the red-team panel for the
// selected workflow: the three runs an administrator can queue, the full assessment that runs
// them as a chain, the newest note such a chain left, the candidates the runs recorded that wait
// for a reviewer, and the newest summary of each run.
//
// A queued job is not executed work, a candidate is not a finding, and everything a run or a tool
// reported is outside text: it is only ever rendered as a text node.
//
// The panel makes three reads, each with its own state, so that one that fails or is slow does
// not take the others with it: the list of waiting candidates, the ledgers of surfaces and
// evidence, and the classes of the checks that the listed candidates name. The panel stays
// mounted for its workflow while the red-team panel reads another ledger page, so a review note
// that is typed but not sent is kept. Another workflow is another panel.

import {
  type ReactNode,
  type Ref,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import { type ApiClient, errorCodeOf } from '../api.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { Button, Dialog, Field, INPUT, Link, Mark, useApp } from '../ui.js';
import { StatusPill } from './parity-ui.js';
import { actionLink, ErrorLine, hint, useAction } from './workflow-ui.js';
import {
  redteamCandidateListSchema,
  redteamFindingReviewResultSchema,
  redteamWorkflowDetailSchema,
  type RedteamAssessmentResult,
  type RedteamQueueResult,
  type RedteamWorkflowDetail,
  type RedteamWorkflowItem,
} from './redteam-api.js';
import {
  ActiveChecksDialog,
  AssessmentDialog,
  CrawlDialog,
  TemplatesDialog,
} from './redteam-active-dialogs.js';
import {
  ACTIVE_RUNS,
  ACTIVE_RUN_KINDS,
  CANDIDATE_OPERATION,
  CANDIDATE_PAGE_SIZE,
  MORE_CANDIDATES_FAILED,
  activeCheckSurfaces,
  assessmentQueuedSentence,
  REVIEW_CONFLICT_SENTENCE,
  REVIEW_NOTE_MAX,
  canReviewCandidates,
  candidateCheckIds,
  candidateCheckLabel,
  candidateCountSentence,
  candidateMerge,
  candidateNext,
  candidatePageStamp,
  candidatePageUsable,
  candidateQuery,
  candidateSurfaceLabel,
  candidateView,
  type CandidateReviews,
  checkClassMerge,
  checkClassQuery,
  checkClassRestart,
  checkClassStart,
  launchBlockerSentence,
  launchBlockers,
  ledgerMerge,
  ledgerQuery,
  ledgerStart,
  queuedSentence,
  reviewErrorSentence,
  sealedPrincipals,
  ledgerView,
  type ActiveRunKind,
  type CandidateItem,
  type CandidateList,
  type CheckClassProgress,
  type LedgerProgress,
} from './redteam-active-model.js';

const LAUNCHES: Readonly<Record<ActiveRunKind, { action: string; about: string }>> = {
  active: {
    action: 'Run active checks',
    about:
      'Native check catalog. Sends bounded, non-destructive payloads to reviewed surfaces and compares the responses.',
  },
  crawl: {
    action: 'Crawl for endpoints',
    about:
      'Bundled katana crawler. Reads pages of the in-scope origins and stores the endpoints it finds as surfaces for review.',
  },
  templates: {
    action: 'Run template checks',
    about:
      'Bundled nuclei templates. Requests known exposure and vulnerability patterns and stores matches as candidates for review.',
  },
};
const ASSESSMENT_LAUNCH = {
  action: 'Run full assessment',
  about:
    'One acknowledgement for the three runs as a chain: a crawl, then active checks, then template checks. Each stage is a bounded job that queues the next one. Every weakness a stage finds waits for review as a candidate.',
};

/** Follows the ledger cursors of one workflow to the end, or to the bound of the read. */
async function readLedger(api: ApiClient, workflowId: string): Promise<LedgerProgress> {
  let progress = ledgerStart();
  for (;;) {
    const query = ledgerQuery(workflowId, progress);
    if (query === null) return progress;
    progress = ledgerMerge(
      progress,
      await api.call('redteam.workflow_get', query, redteamWorkflowDetailSchema)
    );
  }
}

/** Reads the waiting candidates of one workflow from the oldest until the list holds `depth`. */
async function readCandidates(
  api: ApiClient,
  workflowId: string,
  depth: number
): Promise<CandidateList> {
  let list = candidateMerge(
    null,
    await api.call(
      CANDIDATE_OPERATION,
      candidateQuery(workflowId, null, depth),
      redteamCandidateListSchema
    )
  );
  for (;;) {
    const query = candidateNext(workflowId, list, depth);
    if (query === null) return list;
    const held = list.candidates.length;
    list = candidateMerge(
      list,
      await api.call(CANDIDATE_OPERATION, query, redteamCandidateListSchema)
    );
    // A page that adds nothing would be asked for again without end.
    if (list.candidates.length === held) return list;
  }
}

/** Reads on in the check ledger until the class of every needed check is known. */
async function readCheckClasses(
  api: ApiClient,
  workflowId: string,
  from: CheckClassProgress,
  checkIds: readonly string[]
): Promise<CheckClassProgress> {
  let progress = from;
  for (;;) {
    const query = checkClassQuery(workflowId, progress, checkIds);
    if (query === null) return progress;
    progress = checkClassMerge(
      progress,
      await api.call('redteam.workflow_get', query, redteamWorkflowDetailSchema)
    );
  }
}

function Candidate({
  candidate,
  surface,
  checkClass,
  canReview,
  busy,
  rejecting,
  note,
  problem,
  focusTarget,
  setNote,
  onAccept,
  onReject,
}: {
  candidate: CandidateItem;
  /** The linked surface and the class of the linked check, in words. */
  surface: string;
  checkClass: string;
  canReview: boolean;
  busy: boolean;
  /** The rejection of this candidate is pending. Its button keeps focus meanwhile. */
  rejecting: boolean;
  note: string;
  problem: string | null;
  /** Set for the row that takes focus when the control that added it leaves the page. */
  focusTarget: Ref<HTMLLIElement> | undefined;
  setNote: (note: string) => void;
  onAccept: () => void;
  onReject: () => void;
}): ReactNode {
  const id = useId();
  return (
    <li
      ref={focusTarget}
      tabIndex={focusTarget === undefined ? undefined : -1}
      aria-labelledby={`${id}-title`}
      className="flex min-w-0 scroll-mt-20 flex-col gap-2 border-b border-line py-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <strong id={`${id}-title`} className="min-w-0">
          {candidate.title.text}
        </strong>
        <Mark value={candidate.severity} />
        <StatusPill>Confidence: {candidate.confidence}</StatusPill>
        <StatusPill tone="warn">Awaiting review</StatusPill>
      </div>
      <dl className="grid gap-x-3 gap-y-1 text-sm md:grid-cols-[max-content_1fr]">
        <dt className="text-muted">Surface</dt>
        <dd className="min-w-0">{surface}</dd>
        <dt className="text-muted">Check class</dt>
        <dd className="min-w-0">{checkClass}</dd>
        <dt className="text-muted">Recorded</dt>
        <dd>
          <time dateTime={candidate.created_at}>{formatTime(candidate.created_at)}</time>
        </dd>
      </dl>
      <details>
        <summary className="text-sm font-medium" aria-describedby={`${id}-title`}>
          Reproduction, impact and remediation
        </summary>
        <div className="mt-2 flex flex-col gap-2 text-sm">
          <p className="whitespace-pre-wrap">Reproduction: {candidate.reproduction.text}</p>
          <p className="whitespace-pre-wrap">Impact: {candidate.impact.text}</p>
          <p className="whitespace-pre-wrap">Remediation: {candidate.remediation.text}</p>
        </div>
      </details>
      {canReview ? (
        <>
          <Field
            label="Review note (optional)"
            htmlFor={`${id}-note`}
            hint={
              candidate.check_id === null
                ? 'Kept in the workflow evidence with your decision when you accept or reject.'
                : 'Kept in the workflow evidence with your decision when you accept or reject, and saved as the note of the linked check.'
            }
          >
            <textarea
              id={`${id}-note`}
              className={`${INPUT} py-2`}
              rows={2}
              maxLength={REVIEW_NOTE_MAX}
              disabled={busy}
              value={note}
              aria-describedby={`${id}-title`}
              onChange={(event) => setNote(event.target.value)}
            />
          </Field>
          {problem === null ? null : (
            <p className="text-sm text-danger" role="alert">
              {problem}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button disabled={busy} aria-describedby={`${id}-title`} onClick={onAccept}>
              Accept candidate
            </Button>
            <Button
              disabled={busy}
              busy={rejecting}
              aria-describedby={`${id}-title`}
              onClick={onReject}
            >
              Reject candidate
            </Button>
          </div>
        </>
      ) : null}
    </li>
  );
}

export function RedteamActivePanel({
  workflow,
  detail,
  busy,
  onChanged,
}: {
  workflow: RedteamWorkflowItem;
  /**
   * The detail the red-team panel shows, or null while it reads another page of a ledger. A new
   * one means the workflow was read again. The panel keeps the last one meanwhile.
   */
  detail: RedteamWorkflowDetail | null;
  /** A write of the surrounding panel is pending. */
  busy: boolean;
  /** Asks the surrounding panel to read the workflow again. */
  onChanged: () => void;
}): ReactNode {
  const { api, account } = useApp();
  const id = useId();
  const launch = useAction();
  const review = useAction();
  const more = useAction();
  const [openKind, setOpenKind] = useState<ActiveRunKind | 'assessment' | null>(null);
  // What the last queue call answered, in the panel's own words. An answer that queued nothing
  // new is marked, so that it reads differently from a queued job.
  const [queued, setQueued] = useState<{ text: string; deduplicated: boolean } | null>(null);
  const [notes, setNotes] = useState<Readonly<Record<string, string>>>({});
  // Candidates this session decided, or learned that someone else decided. The server confirmed
  // each one, so it leaves the list at once instead of waiting for the next read.
  const [settled, setSettled] = useState<Readonly<Record<string, true>>>({});
  // The decisions of this session, counted when a request begins and when it is answered. A
  // page of candidates that overlaps one may or may not count it, so such a page is not shown.
  const reviews = useRef<CandidateReviews>({ started: 0, finished: 0 });
  const [actingId, setActingId] = useState<string | null>(null);
  // The candidate whose acceptance is being confirmed. The dialog holds it even when a fresh
  // read no longer lists it, so a confirmation never vanishes under the reviewer: the server
  // then answers with a conflict, which is shown.
  const [accepting, setAccepting] = useState<CandidateItem | null>(null);
  const [outcome, setOutcome] = useState<{ conflict: boolean; text: string } | null>(null);
  const candidatesHeading = useRef<HTMLHeadingElement>(null);
  const moveFocus = useRef(false);
  // The last detail the red-team panel read for this workflow. While it reads another ledger
  // page it has none to give, and the panel goes on with this one.
  const [known, setKnown] = useState(detail);
  if (detail !== null && detail !== known) setKnown(detail);
  // The panel reads nothing before the red-team panel has read the workflow once: its first
  // request is then never ahead of the read that decides whether the workflow can be shown.
  const started = known !== null;

  // How many candidates a read from the start asks for: what Show more has put on screen. A
  // refresh therefore keeps the rows a reviewer reached, with their notes.
  const depth = useRef(CANDIDATE_PAGE_SIZE);
  const candidateLoad = useLoad(
    () => readCandidates(api, workflow.id, depth.current),
    `candidates:${workflow.id}`,
    { enabled: started }
  );
  // Pages that Show more added to the list of the last read from the start. A newer read from
  // the start replaces both.
  const [grown, setGrown] = useState<{ base: CandidateList; list: CandidateList } | null>(null);
  // The first candidate of the last page, which takes focus when Show more leaves the page.
  const [arrivedId, setArrivedId] = useState<string | null>(null);
  const arrived = useRef<HTMLLIElement>(null);
  const list =
    candidateLoad.data !== null && grown !== null && grown.base === candidateLoad.data
      ? grown.list
      : candidateLoad.data;
  const view = list === null ? null : candidateView(list, settled);
  const candidates = view?.shown ?? [];

  const ledgerLoad = useLoad(() => readLedger(api, workflow.id), `ledger:${workflow.id}`, {
    enabled: started,
  });
  const ledger = ledgerLoad.data === null ? null : ledgerView(ledgerLoad.data);

  // The classes of the checks that the listed candidates name. The read goes on from where it
  // stopped when the list grows, and starts over for what is still missing after a refresh.
  const checkIds = candidateCheckIds(candidates);
  const checkProgress = useRef(checkClassStart());
  const checkFromStart = useRef(false);
  const checkLoad = useLoad(
    async () => {
      const from = checkFromStart.current
        ? checkClassRestart(checkProgress.current)
        : checkProgress.current;
      checkFromStart.current = false;
      const progress = await readCheckClasses(api, workflow.id, from, checkIds);
      checkProgress.current = progress;
      return progress;
    },
    `checks:${workflow.id}:${checkIds.join(',')}`,
    { enabled: started && checkIds.length > 0, keepPreviousData: true }
  );

  const reloadCandidates = candidateLoad.reload;
  const reloadLedger = ledgerLoad.reload;
  const reloadChecks = checkLoad.reload;
  const forgetMore = more.reset;
  const readDetail = useRef(known);
  useEffect(() => {
    if (known === null || readDetail.current === known) return;
    // The first detail starts the reads. Every later one reads again.
    const first = readDetail.current === null;
    readDetail.current = known;
    if (first) return;
    reloadCandidates();
    reloadLedger();
    checkFromStart.current = true;
    reloadChecks();
    // The read from the start asks for every page that Show more asked for, also one that failed.
    forgetMore();
  }, [known, reloadCandidates, reloadLedger, reloadChecks, forgetMore]);
  // A decision removes the row that held focus, and so does a last page that adds no row. Hand
  // focus to the heading of the list in the render that removes it, after the confirmation
  // dialog has closed.
  useLayoutEffect(() => {
    if (!moveFocus.current) return;
    moveFocus.current = false;
    candidatesHeading.current?.focus({ preventScroll: true });
  }, [settled, accepting, grown]);
  // The last page removes Show more, which held focus. Its first candidate takes it.
  useLayoutEffect(() => {
    if (arrivedId !== null) arrived.current?.focus();
  }, [arrivedId]);

  const isAdmin = account.role === 'admin';
  const canReview = canReviewCandidates(account.role);
  const principals = sealedPrincipals(known?.principals ?? []);
  // Null while the surfaces are unread: the dialog then says so instead of listing none.
  const surfaces = ledger === null ? null : activeCheckSurfaces(ledger.surfaces);
  // A pending launch sits behind its own modal dialog, so it does not disable the page: the
  // launch button must be able to take focus back in the render that closes the dialog.
  const disabled = busy || review.busy;
  const dialog = {
    workflow,
    principals,
    action: launch,
    onClose: () => setOpenKind(null),
    onQueued: (kind: ActiveRunKind, result: RedteamQueueResult) => {
      setOpenKind(null);
      setQueued({
        text: queuedSentence(kind, result.scan_job.deduplicated),
        deduplicated: result.scan_job.deduplicated,
      });
      onChanged();
    },
  };
  const assessmentNote = ledger?.assessmentNote ?? null;
  const classes = checkLoad.data?.classes ?? null;
  const classState = checkLoad.loading ? 'reading' : checkLoad.error === null ? 'read' : 'failed';

  function closeAccept(): void {
    if (review.busy || accepting === null) return;
    // A fresh read can have removed the row whose button opened the dialog. Focus then has no
    // opener to return to, so it goes to the heading of the list.
    if (!candidates.some((candidate) => candidate.id === accepting.id)) moveFocus.current = true;
    setAccepting(null);
  }

  function decide(candidate: CandidateItem, decision: 'accepted' | 'rejected'): void {
    const note = (notes[candidate.id] ?? '').trim();
    setOutcome(null);
    setActingId(candidate.id);
    review.run(async () => {
      let conflict = false;
      // From here until the answer, the server may or may not have committed the decision.
      reviews.current.started += 1;
      try {
        await api.call(
          'redteam.finding_review',
          { id: candidate.id, decision, ...(note ? { note } : {}) },
          redteamFindingReviewResultSchema
        );
      } catch (error) {
        // Someone else decided it first. Nothing of this decision was saved.
        if (errorCodeOf(error) !== 'conflict') throw error;
        conflict = true;
      } finally {
        reviews.current.finished += 1;
      }
      moveFocus.current = true;
      setSettled((current) => ({ ...current, [candidate.id]: true }));
      setAccepting(null);
      setOutcome({
        conflict,
        text: conflict
          ? REVIEW_CONFLICT_SENTENCE
          : decision === 'accepted'
            ? 'Accepted the candidate. It is filed in the pentest finding lifecycle of the linked engagement.'
            : 'Rejected the candidate. No finding was filed.',
      });
      onChanged();
    });
  }

  function showMore(): void {
    const base = candidateLoad.data;
    if (base === null || list === null || list.nextCursor === null) return;
    const cursor = list.nextCursor;
    const held = new Set(list.candidates.map((candidate) => candidate.id));
    // A read from the start that begins meanwhile reads this page too.
    depth.current = list.candidates.length + CANDIDATE_PAGE_SIZE;
    const stamp = candidatePageStamp(reviews.current);
    more.run(async () => {
      const page = await api.call(
        CANDIDATE_OPERATION,
        candidateQuery(workflow.id, cursor),
        redteamCandidateListSchema
      );
      // A decision overlaps this page: it began after the page was asked for, or it was
      // unanswered then. The count of the page may already leave that candidate out while the
      // list still holds the row, so the two would not add up, whichever answer came first.
      // The read from the start that follows a decision reads this page too.
      if (!candidatePageUsable(reviews.current, stamp)) return;
      // An answer that arrives after a newer read from the start is not shown: that read asked
      // for this page as well.
      setGrown({ base, list: candidateMerge(list, page) });
      if (page.next_cursor !== null) return;
      const first = page.candidates.find((candidate) => !held.has(candidate.id));
      if (first === undefined) moveFocus.current = true;
      setArrivedId(first?.id ?? null);
    });
  }

  if (known === null) return null;
  const blockers = launchBlockers({
    isAdmin,
    executionMode: workflow.execution_mode,
    writeAcknowledged: workflow.write_acknowledged,
    includeRules: known.scopes.filter((scope) => !scope.exclude).length,
  });
  return (
    <section className="flex min-w-0 flex-col gap-3" aria-labelledby={`${id}-title`}>
      <h2 id={`${id}-title`} className="text-lg font-semibold">
        Active testing
      </h2>
      <p className={hint}>
        Active testing sends requests that try to prove a weakness in the authorized scope. A run is
        queued for the scanner service, and every weakness it finds waits for a reviewer. A surface
        it discovers waits for review too, unless a full assessment was queued to accept discovered
        surfaces.
      </p>
      {blockers.length > 0 ? (
        <div className="v2-callout" data-tone="neutral">
          <div className="flex min-w-0 flex-col gap-1">
            {isAdmin ? (
              <>
                <span>
                  Active checks, a crawl, template checks and a full assessment cannot be queued on
                  this workflow yet.
                </span>
                <ul className="list-disc pl-5">
                  {blockers.map((blocker) => (
                    <li key={blocker}>{launchBlockerSentence(blocker, workflow.execution_mode)}</li>
                  ))}
                </ul>
              </>
            ) : (
              <span>{launchBlockerSentence('role', workflow.execution_mode)}</span>
            )}
            {canReview ? <span>You can still review the candidates below.</span> : null}
          </div>
        </div>
      ) : (
        <ul className="grid gap-3 md:grid-cols-3">
          <li className="flex min-w-0 flex-col items-start gap-2 rounded-[var(--radius-control)] border border-line bg-surface p-3 md:col-span-3">
            <Button
              disabled={disabled}
              aria-describedby={`${id}-assessment-about`}
              onClick={() => {
                launch.reset();
                setOpenKind('assessment');
              }}
            >
              {ASSESSMENT_LAUNCH.action}
            </Button>
            <p id={`${id}-assessment-about`} className="text-xs text-muted">
              {ASSESSMENT_LAUNCH.about}
            </p>
          </li>
          {ACTIVE_RUN_KINDS.map((kind) => (
            <li
              key={kind}
              className="flex min-w-0 flex-col items-start gap-2 rounded-[var(--radius-control)] border border-line bg-surface p-3"
            >
              <Button
                disabled={disabled}
                aria-describedby={`${id}-${kind}-about`}
                onClick={() => {
                  launch.reset();
                  setOpenKind(kind);
                }}
              >
                {LAUNCHES[kind].action}
              </Button>
              <p id={`${id}-${kind}-about`} className="text-xs text-muted">
                {LAUNCHES[kind].about}
              </p>
            </li>
          ))}
        </ul>
      )}
      {queued === null ? null : (
        <div className="v2-callout" data-tone={queued.deduplicated ? 'warn' : 'neutral'}>
          <p role="status" className="min-w-0">
            {queued.text}{' '}
            <Link to="/jobs" className={`${actionLink} underline`}>
              Open Jobs
            </Link>{' '}
            to follow the state of the job.
          </p>
        </div>
      )}
      {ledger === null || assessmentNote === null ? null : (
        <p className="min-w-0 text-sm">
          <span className="font-medium">Latest full assessment note:</span>{' '}
          <span>{assessmentNote.summary.text}</span>{' '}
          <span className="text-muted">
            Recorded{' '}
            <time dateTime={assessmentNote.created_at}>
              {formatTime(assessmentNote.created_at)}
            </time>
            .
            {ledger.partial.evidence
              ? ` This panel read the oldest ${ledger.rowBound} evidence records, so a later note can be missing.`
              : ''}
          </span>
        </p>
      )}

      <div className="flex min-w-0 flex-col gap-2">
        <h3
          id={`${id}-candidates`}
          ref={candidatesHeading}
          tabIndex={-1}
          className="scroll-mt-20 text-base font-semibold"
        >
          Candidates awaiting review
        </h3>
        <p className={hint}>
          A candidate is a weakness that a run proved or a template matched. It is not a finding.
          Accepting files it into the pentest finding lifecycle of the linked engagement; rejecting
          files nothing. A decision on a candidate is final.
          {canReview ? '' : ' Your account cannot review candidates.'}
        </p>
        {outcome === null ? null : outcome.conflict ? (
          <p className="text-sm text-danger" role="alert">
            {outcome.text}
          </p>
        ) : (
          <p className="text-sm text-success" role="status">
            {outcome.text}
          </p>
        )}
        <ErrorLine error={candidateLoad.error} retry={reloadCandidates} />
        {view === null ? (
          <p className="text-sm text-muted" role={candidateLoad.loading ? 'status' : undefined}>
            {candidateLoad.loading
              ? 'Reading candidates...'
              : 'Candidates were not read. Select Retry.'}
          </p>
        ) : (
          <>
            <p className="text-sm text-muted" role="status">
              {candidateCountSentence(view)}
            </p>
            {candidates.length === 0 ? null : (
              <ul aria-labelledby={`${id}-candidates`}>
                {candidates.map((candidate) => (
                  <Candidate
                    key={candidate.id}
                    candidate={candidate}
                    surface={candidateSurfaceLabel(
                      candidate,
                      ledger?.surfaces ?? null,
                      ledgerLoad.loading
                    )}
                    checkClass={candidateCheckLabel(candidate, classes, classState)}
                    canReview={canReview}
                    busy={disabled}
                    rejecting={review.busy && accepting === null && actingId === candidate.id}
                    note={notes[candidate.id] ?? ''}
                    problem={
                      review.error !== null && accepting === null && actingId === candidate.id
                        ? reviewErrorSentence(review.error)
                        : null
                    }
                    focusTarget={candidate.id === arrivedId ? arrived : undefined}
                    setNote={(note) =>
                      setNotes((current) => ({ ...current, [candidate.id]: note }))
                    }
                    onAccept={() => {
                      review.reset();
                      setOutcome(null);
                      setAccepting(candidate);
                    }}
                    onReject={() => decide(candidate, 'rejected')}
                  />
                ))}
              </ul>
            )}
            {view.more ? (
              <div className="flex min-w-0 flex-col items-start gap-2">
                {more.error === null ? null : (
                  <p className="text-sm text-danger" role="alert">
                    {MORE_CANDIDATES_FAILED}
                  </p>
                )}
                <Button
                  disabled={disabled || candidateLoad.loading}
                  busy={more.busy}
                  onClick={showMore}
                >
                  Show more candidates
                </Button>
              </div>
            ) : null}
          </>
        )}
      </div>

      <div className="flex min-w-0 flex-col gap-2">
        <h3 className="text-base font-semibold">Latest runs</h3>
        <p className={hint}>
          The newest summary that each kind of run wrote when it ended. A job that is queued,
          running or failed has written none.
        </p>
        <ErrorLine error={ledgerLoad.error} retry={reloadLedger} />
        {ledger === null ? (
          <p className="text-sm text-muted" role={ledgerLoad.loading ? 'status' : undefined}>
            {ledgerLoad.loading
              ? 'Reading run summaries...'
              : 'Run summaries were not read. Select Retry.'}
          </p>
        ) : (
          <>
            {ledger.partial.evidence ? (
              <p className="text-sm text-warn" role="status">
                This workflow holds more than {ledger.rowBound} evidence records. This list reads
                the oldest {ledger.rowBound}, so a later run can be missing from it. Use the
                Evidence pages below to reach later records.
              </p>
            ) : null}
            <dl className="grid gap-x-3 gap-y-2 text-sm md:grid-cols-[max-content_1fr]">
              {ACTIVE_RUN_KINDS.map((kind) => {
                const run = ledger.runs[kind];
                return (
                  <div key={kind} className="contents">
                    <dt className="font-medium">{ACTIVE_RUNS[kind].name}</dt>
                    <dd className="min-w-0">
                      {run === null ? (
                        <span className="text-muted">No run summary recorded.</span>
                      ) : (
                        <>
                          <span>{run.summary.text}</span>{' '}
                          <span className="text-muted">
                            Recorded{' '}
                            <time dateTime={run.created_at}>{formatTime(run.created_at)}</time>.
                          </span>
                        </>
                      )}
                    </dd>
                  </div>
                );
              })}
            </dl>
          </>
        )}
      </div>

      <ActiveChecksDialog
        open={openKind === 'active'}
        surfaces={surfaces}
        surfacesPartial={ledger?.partial.surfaces ?? false}
        {...dialog}
      />
      <CrawlDialog open={openKind === 'crawl'} {...dialog} />
      <TemplatesDialog open={openKind === 'templates'} {...dialog} />
      <AssessmentDialog
        open={openKind === 'assessment'}
        workflow={workflow}
        principals={principals}
        action={launch}
        onClose={() => setOpenKind(null)}
        onQueued={(result: RedteamAssessmentResult) => {
          setOpenKind(null);
          setQueued({ text: assessmentQueuedSentence(result.stages), deduplicated: false });
          onChanged();
        }}
      />
      <Dialog open={accepting !== null} title="Accept this candidate?" onClose={closeAccept}>
        {accepting === null ? null : (
          <>
            <p className="text-sm font-medium">{accepting.title.text}</p>
            <p className="text-sm">
              Accepting files this candidate into the pentest finding lifecycle of the linked
              engagement
              {accepting.check_id === null ? '' : ' and marks its check as a finding'}. This records
              a human review decision. You cannot change it afterward.
            </p>
            {(notes[accepting.id] ?? '').trim() ? (
              <p className="whitespace-pre-wrap text-sm text-muted">
                Review note: {(notes[accepting.id] ?? '').trim()}
              </p>
            ) : null}
            {review.error === null ? null : (
              <p className="text-sm text-danger" role="alert">
                {reviewErrorSentence(review.error)}
              </p>
            )}
            <div className="flex flex-wrap justify-end gap-2">
              <Button disabled={review.busy} onClick={closeAccept}>
                Cancel
              </Button>
              <Button
                variant="primary"
                busy={review.busy}
                onClick={() => decide(accepting, 'accepted')}
              >
                Accept candidate
              </Button>
            </div>
          </>
        )}
      </Dialog>
    </section>
  );
}
