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
    readonly max_requests: number;
  };
}

export interface PipelineResult {
  readonly accepted_surfaces: number;
  readonly next_stage: string | null;
}

const NOTHING: PipelineResult = { accepted_surfaces: 0, next_stage: null };
export const STAGE_FAILED = 'The stage failed. The scan job has the reason.';
const STAGE_TAKEN = 'A run of the next stage was already queued or running for this workflow.';

/** Thrown by a stage that has already left its note and continued or ended the chain. */
export class PipelineSettled extends Error {}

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
  return db.begin('isolation level read committed', async (tx) => {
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
            pipeline: { ...pipeline, active_rounds: rounds + 1 },
            requested_by: step.requester,
          },
          dedupe_key: `redteam:active:${step.workflowId}:round:${rounds + 1}`,
          priority: 10,
          max_attempts: 1,
          lease_seconds: 1800,
        }
      );
      if (!round.deduplicated) {
        await note(
          tx,
          step,
          `The active stage runs again for the ${accepted} surfaces it accepted (round ${rounds + 1} of ${REDTEAM_ASSESSMENT_ACTIVE_ROUNDS}).`,
          { next_stage: 'active', active_round: rounds + 1 }
        );
        return { accepted_surfaces: accepted, next_stage: 'active' };
      }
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
    const queued = await enqueueScanJob(
      { db: tx, actor: { kind: 'system' }, now: step.now },
      {
        kind: stage === 'active' ? REDTEAM_ACTIVE : REDTEAM_TEMPLATES,
        payload: {
          workflow_id: step.workflowId,
          acknowledged: true,
          ...(step.principalId === undefined ? {} : { principal_id: step.principalId }),
          ...options,
          pipeline: { accept_discovered: pipeline.accept_discovered, steps: rest },
          requested_by: step.requester,
        },
        dedupe_key: `redteam:${stage}:${step.workflowId}`,
        priority: 10,
        max_attempts: 1,
        lease_seconds: 1800,
      }
    );
    // The job that holds the place was queued on its own and carries no pipeline. Saying that
    // the chain continues would be false.
    if (queued.deduplicated) {
      await endPipeline(tx, step, STAGE_TAKEN);
      return { accepted_surfaces: accepted, next_stage: null };
    }
    return { accepted_surfaces: accepted, next_stage: stage };
  });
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
  await continuePipeline(db, { ...step, discovered: [] });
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
