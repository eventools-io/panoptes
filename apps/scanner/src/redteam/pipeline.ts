// Continues an autonomous assessment after one of its stages.
//
// An assessment is one acknowledged request for a fixed chain of stages. Each stage is a job of
// its own; when it ends, it calls this to accept what it discovered (only if the request said
// so) and to queue the stage after it. Nothing here widens authority. Before anything is
// accepted or queued, the workflow consent and the requester are checked again, and the next
// stage checks both for every request it sends. Whenever a chain ends before its last stage,
// a note in the workflow evidence says where and why.

import { createHash } from 'node:crypto';
import {
  REDTEAM_ACTIVE,
  REDTEAM_TEMPLATES,
  enqueueScanJob,
  planRedteamWorkflow,
} from '@panoptes/capabilities';
import {
  REDTEAM_ASSESSMENT_ACTIVE_ROUNDS,
  type RedteamAssessmentStage,
  type RedteamPipeline,
  type RedteamRequester,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { ADMISSION_REFUSALS, requesterActive } from './admission.js';

export interface PipelineStage {
  readonly workflowId: string;
  /** The stage that is running, or has just run. */
  readonly stage: RedteamAssessmentStage;
  readonly principalId: string | undefined;
  readonly requester: RedteamRequester;
  readonly pipeline: RedteamPipeline | undefined;
  /** The job's cancellation signal. A stage that was interrupted hands nothing on. */
  readonly signal?: AbortSignal | undefined;
  /** The scan job of this stage. A job that lost its claim hands nothing on. */
  readonly jobId?: string | undefined;
  /** How long a stage waits for the job that queued it to be settled. For tests. */
  readonly parentWaitMs?: number | undefined;
}

export interface PipelineStep extends PipelineStage {
  /** Surfaces this stage stored for review. */
  readonly discovered: readonly string[];
  readonly now: Date;
  /**
   * The options of the active stage, given by that stage itself. When it accepted surfaces of
   * its own, it runs again with them before the chain moves on.
   */
  readonly again?: {
    readonly coverage: 'full' | 'ledger';
    readonly include_mutating: boolean;
    readonly include_timing: boolean;
    readonly max_requests: number;
  };
  /**
   * True when this stage's own job ends as failed although the chain goes on: a stage that
   * could not start. Its successor is then not bound to it.
   */
  readonly unfinishedParent?: boolean;
}

export interface PipelineResult {
  readonly accepted_surfaces: number;
  readonly next_stage: string | null;
}

const NOTHING: PipelineResult = { accepted_surfaces: 0, next_stage: null };
export const STAGE_FAILED = 'The stage failed. The scan job has the reason.';
const STAGE_TAKEN = 'A run of the next stage was already queued or running for this workflow.';
export const PARENT_UNFINISHED = 'The stage before this one did not finish.';
/** The handoff is the last thing a stage does, so its job is settled a moment later. */
const PARENT_WAIT_MS = 30_000;

/** Undoes the insert of the next stage's job: its place, or the workflow's one active run, is held. */
class StageTaken extends Error {}

/** Thrown by a stage that has already left its note and continued or ended the chain. */
export class PipelineSettled extends Error {}

/** Rolls the handoff back: the stage was interrupted or no longer holds its job. */
class PipelineInterrupted extends Error {}

/**
 * Whether this stage may still hand on. The job loop records an interrupted or expired job as
 * failed; a successor queued by such a job would continue an assessment that its parent did
 * not finish. Checked inside the handoff transaction, first and again as the last thing
 * before the commit. The row lock keeps the job's state as it is until the transaction ends,
 * and the signal is read once more after the query, so an interruption during it counts.
 */
async function stillOwned(tx: TransactionSql, step: PipelineStage): Promise<boolean> {
  // Read anew each time: the signal can be raised between two readings.
  const interrupted = (): boolean => step.signal?.aborted === true;
  if (interrupted()) return false;
  if (step.jobId !== undefined) {
    const [job] = await tx<{ state: string }[]>`
      select state from scan_jobs where id = ${step.jobId} for share`;
    // A job row that is gone or no longer claimed is not this stage's to continue.
    if (job?.state !== 'claimed') return false;
  }
  return !interrupted();
}

// The time is the wall clock, not the transaction's start: two notes of one transaction must
// still read in the order they were written.
async function note(
  db: Sql | TransactionSql,
  stage: PipelineStage,
  summary: string,
  outcome: Record<string, string | number | null>
): Promise<void> {
  await db`
    insert into redteam_evidence
      (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
    select id, null, 'probe', ${summary},
      ${db.json({ assessment: true, stage: stage.stage })}, ${db.json(outcome)},
      ${createHash('sha256').update(summary).digest('hex')}, clock_timestamp()
    from redteam_workflows where id = ${stage.workflowId}`;
}

function unrun(pipeline: RedteamPipeline): string {
  const names = pipeline.steps.map((step) => step.stage);
  if (names.length === 0) return '';
  return names.length === 1
    ? ` The ${names[0]} stage did not run.`
    : ` The ${names.join(' and ')} stages did not run.`;
}

/**
 * Ends the chain at this stage and says so in the workflow evidence. A stage that is not part
 * of an assessment records nothing.
 */
export async function endPipeline(
  db: Sql | TransactionSql,
  stage: PipelineStage,
  reason: string
): Promise<PipelineResult> {
  const pipeline = stage.pipeline;
  if (pipeline === undefined) return NOTHING;
  await note(
    db,
    stage,
    `The assessment ended at the ${stage.stage} stage: ${reason}${unrun(pipeline)}`,
    { next_stage: null, stages_not_run: pipeline.steps.length }
  );
  return NOTHING;
}

/**
 * Accepts the stage's discoveries when the assessment asked for that, then queues the next
 * stage. The checks, the acceptance and the queueing are one transaction. Returns what it did,
 * for the stage's run summary.
 */
export async function continuePipeline(db: Sql, step: PipelineStep): Promise<PipelineResult> {
  const pipeline = step.pipeline;
  if (pipeline === undefined) return NOTHING;
  try {
    return await handOn(db, step, pipeline);
  } catch (error) {
    if (!(error instanceof PipelineInterrupted)) throw error;
    // Nothing of the handoff was committed. The chain ends with the interrupted stage.
    return endPipeline(db, step, ADMISSION_REFUSALS.cancelled);
  }
}

async function handOn(
  db: Sql,
  step: PipelineStep,
  pipeline: RedteamPipeline
): Promise<PipelineResult> {
  return db.begin('isolation level read committed', async (tx) => {
    if (!(await stillOwned(tx, step))) throw new PipelineInterrupted();
    const result = await decide(tx, step, pipeline);
    // The last thing before the commit, whatever the stage decided: an interruption during
    // the writes above undoes all of them, the acceptance, the notes and the queued job.
    if (!(await stillOwned(tx, step))) throw new PipelineInterrupted();
    return result;
  });
}

/** What the handoff does inside its transaction. The caller guards it at both ends. */
async function decide(
  tx: TransactionSql,
  step: PipelineStep,
  pipeline: RedteamPipeline
): Promise<PipelineResult> {
  // The successor names this stage's job. It runs only when that job finished, which closes
  // the one gap that no check in here can: an interruption while this transaction commits.
  const parent =
    step.unfinishedParent === true || step.jobId === undefined ? {} : { parent_job: step.jobId };
  const [workflow] = await tx<{ write_acknowledged: boolean; execution_mode: string }[]>`
      select write_acknowledged, execution_mode from redteam_workflows where id = ${step.workflowId}`;
  // Consent was withdrawn while this stage ran: neither accept nor continue.
  if (
    workflow === undefined ||
    !workflow.write_acknowledged ||
    workflow.execution_mode !== 'offensive'
  )
    return endPipeline(tx, step, ADMISSION_REFUSALS.consent);
  if (!(await requesterActive(tx, step.requester)))
    return endPipeline(tx, step, ADMISSION_REFUSALS.requester);
  let accepted = 0;
  if (pipeline.accept_discovered && step.discovered.length > 0) {
    const rows = await tx`
        update redteam_surfaces set review_status = 'accepted', updated_at = ${step.now}
        where workflow_id = ${step.workflowId} and id = any(${[...step.discovered]}::uuid[])
          and review_status = 'pending' and source in ('katana', 'active-discovery')
        returning id`;
    accepted = rows.length;
    if (accepted > 0) {
      // Planning the new surfaces rewrites the note of every open check. The notes that
      // this and earlier stages wrote (what is incomplete, what waits for review) must
      // survive it.
      const notes = await tx<{ id: string; note: string }[]>`
          select id, note from redteam_checks
          where workflow_id = ${step.workflowId} and note is not null`;
      await planRedteamWorkflow(tx, step.workflowId);
      for (const held of notes)
        await tx`
            update redteam_checks set note = ${held.note}
            where id = ${held.id} and workflow_id = ${step.workflowId} and note is null`;
      await note(
        tx,
        step,
        `The ${step.stage} stage accepted ${accepted} discovered surfaces, as the assessment asked.`,
        {
          accepted_surfaces: accepted,
          requested_by_kind: step.requester.token_id === undefined ? 'account' : 'token',
        }
      );
    }
  }
  const rounds = pipeline.active_rounds ?? 0;
  if (step.again !== undefined && accepted > 0 && rounds < REDTEAM_ASSESSMENT_ACTIVE_ROUNDS) {
    // The stage is still the claimed job of its kind, so the round has a key of its own.
    const round = await enqueueScanJob(
      { db: tx, actor: { kind: 'system' }, now: step.now },
      {
        kind: REDTEAM_ACTIVE,
        payload: {
          workflow_id: step.workflowId,
          acknowledged: true,
          ...(step.principalId === undefined ? {} : { principal_id: step.principalId }),
          ...step.again,
          pipeline: { ...pipeline, active_rounds: rounds + 1, ...parent },
          requested_by: step.requester,
        },
        dedupe_key: `redteam:active:${step.workflowId}:round:${rounds + 1}`,
        priority: 10,
        max_attempts: 1,
        lease_seconds: 1800,
      }
    );
    // The round's place is held by another assessment of this workflow. That job does not
    // carry this chain, so going on to the next stage would skip the round this one needs.
    if (round.deduplicated) {
      await endPipeline(tx, step, STAGE_TAKEN);
      return { accepted_surfaces: accepted, next_stage: null };
    }
    await note(
      tx,
      step,
      `The active stage runs again for the ${accepted} surfaces it accepted (round ${rounds + 1} of ${REDTEAM_ASSESSMENT_ACTIVE_ROUNDS}).`,
      { next_stage: 'active', active_round: rounds + 1 }
    );
    return { accepted_surfaces: accepted, next_stage: 'active' };
  }
  const [next, ...rest] = pipeline.steps;
  if (next === undefined) {
    await note(tx, step, `The assessment finished with the ${step.stage} stage.`, {
      next_stage: null,
      stages_not_run: 0,
    });
    return { accepted_surfaces: accepted, next_stage: null };
  }
  const { stage, ...options } = next;
  // One active run per workflow includes the rounds of another assessment, which hold a key of
  // their own. The round is looked for after the insert, as the queue operation does, so that
  // a round queued at the same moment is seen by one of the two. Only the insert is undone.
  let taken = false;
  try {
    await tx.savepoint(async (inner) => {
      const queued = await enqueueScanJob(
        { db: inner, actor: { kind: 'system' }, now: step.now },
        {
          kind: stage === 'active' ? REDTEAM_ACTIVE : REDTEAM_TEMPLATES,
          payload: {
            workflow_id: step.workflowId,
            acknowledged: true,
            ...(step.principalId === undefined ? {} : { principal_id: step.principalId }),
            ...options,
            pipeline: { accept_discovered: pipeline.accept_discovered, steps: rest, ...parent },
            requested_by: step.requester,
          },
          dedupe_key: `redteam:${stage}:${step.workflowId}`,
          priority: 10,
          max_attempts: 1,
          lease_seconds: 1800,
        }
      );
      // The job that holds the place was queued on its own and carries no pipeline.
      if (queued.deduplicated) throw new StageTaken();
      if (stage !== 'active') return;
      const [round] = await inner<{ id: string }[]>`
        select id from scan_jobs
        where kind = ${REDTEAM_ACTIVE} and state in ('queued', 'claimed')
          and dedupe_key like ${`redteam:active:${step.workflowId}:round:%`} limit 1`;
      if (round !== undefined) throw new StageTaken();
    });
  } catch (error) {
    if (!(error instanceof StageTaken)) throw error;
    taken = true;
  }
  // Saying that the chain continues would be false.
  if (taken) {
    await endPipeline(tx, step, STAGE_TAKEN);
    return { accepted_surfaces: accepted, next_stage: null };
  }
  return { accepted_surfaces: accepted, next_stage: stage };
}

/**
 * For a stage that could not start at all. The stage after it may not need what this one
 * lacked, so the chain goes on; with no stage left, it ends with the reason.
 */
export async function skipStage(db: Sql, step: PipelineStep): Promise<void> {
  const pipeline = step.pipeline;
  if (pipeline === undefined) return;
  const next = pipeline.steps[0];
  if (next === undefined) {
    await endPipeline(db, step, 'The stage could not start.');
    return;
  }
  await note(
    db,
    step,
    `The ${step.stage} stage could not start. The assessment continues with the ${next.stage} stage.`,
    { next_stage: next.stage }
  );
  // This stage's job fails, and the chain goes on all the same.
  await continuePipeline(db, { ...step, discovered: [], unfinishedParent: true });
}

/**
 * Whether the stage that queued this one finished. Its job is settled right after its handoff,
 * so a short wait covers a successor that another scanner claimed at once. A job that failed,
 * was interrupted or is gone did not finish, and neither did one that is still claimed when
 * the wait ends.
 */
async function parentFinished(db: Sql, stage: PipelineStage): Promise<boolean> {
  const parent = stage.pipeline?.parent_job;
  if (parent === undefined) return true;
  const deadline = performance.now() + (stage.parentWaitMs ?? PARENT_WAIT_MS);
  for (;;) {
    const [job] = await db<{ state: string }[]>`
      select state from scan_jobs where id = ${parent}`;
    if (job?.state === 'done') return true;
    if (job?.state !== 'claimed') return false;
    if (stage.signal?.aborted === true || performance.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
}

/**
 * Runs the body of one stage. If it throws, the chain ends here, and the workflow evidence says
 * so; the error still fails the job.
 */
export async function withPipeline<T>(
  db: Sql,
  stage: PipelineStage,
  body: () => Promise<T>
): Promise<T> {
  if (!(await parentFinished(db, stage))) {
    await endPipeline(db, stage, PARENT_UNFINISHED);
    throw new PipelineSettled(PARENT_UNFINISHED);
  }
  try {
    return await body();
  } catch (error) {
    if (!(error instanceof PipelineSettled)) {
      try {
        await endPipeline(db, stage, STAGE_FAILED);
      } catch {
        // The job error below still reports the failure.
      }
    }
    throw error;
  }
}
