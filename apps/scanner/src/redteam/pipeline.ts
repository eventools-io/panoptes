// Continues an autonomous assessment after one of its stages.
//
// An assessment is one acknowledged request for a fixed chain of stages. Each stage is a job of
// its own; when it ends, it calls this to accept what it discovered (only if the request said
// so) and to queue the stage after it. Nothing here widens authority: the next stage reads the
// workflow consent, mode and scope again before it sends anything, so revoking consent stops
// the chain at the next request.

import {
  REDTEAM_ACTIVE,
  REDTEAM_TEMPLATES,
  enqueueScanJob,
  planRedteamWorkflow,
} from '@panoptes/capabilities';
import type { RedteamPipeline } from '@panoptes/core';
import type { Sql } from '@panoptes/db';

export interface PipelineStep {
  readonly workflowId: string;
  readonly principalId: string | undefined;
  readonly pipeline: RedteamPipeline | undefined;
  /** Surfaces this stage stored for review. */
  readonly discovered: readonly string[];
  readonly now: Date;
}

export interface PipelineResult {
  readonly accepted_surfaces: number;
  readonly next_stage: string | null;
}

/**
 * Accepts the stage's discoveries when the assessment asked for that, then queues the next
 * stage. Returns what it did, for the stage's run summary.
 */
export async function continuePipeline(db: Sql, step: PipelineStep): Promise<PipelineResult> {
  const pipeline = step.pipeline;
  if (pipeline === undefined) return { accepted_surfaces: 0, next_stage: null };
  const [workflow] = await db<{ write_acknowledged: boolean; execution_mode: string }[]>`
    select write_acknowledged, execution_mode from redteam_workflows where id = ${step.workflowId}`;
  // Consent was withdrawn while this stage ran: neither accept nor continue.
  if (
    workflow === undefined ||
    !workflow.write_acknowledged ||
    workflow.execution_mode !== 'offensive'
  )
    return { accepted_surfaces: 0, next_stage: null };
  let accepted = 0;
  if (pipeline.accept_discovered && step.discovered.length > 0) {
    const rows = await db`
      update redteam_surfaces set review_status = 'accepted', updated_at = ${step.now}
      where workflow_id = ${step.workflowId} and id = any(${[...step.discovered]}::uuid[])
        and review_status = 'pending' and source in ('katana', 'active-discovery')
      returning id`;
    accepted = rows.length;
    if (accepted > 0) await planRedteamWorkflow(db, step.workflowId);
  }
  const [next, ...rest] = pipeline.steps;
  if (next === undefined) return { accepted_surfaces: accepted, next_stage: null };
  const { stage, ...options } = next;
  await enqueueScanJob(
    { db, actor: { kind: 'system' }, now: step.now },
    {
      kind: stage === 'active' ? REDTEAM_ACTIVE : REDTEAM_TEMPLATES,
      payload: {
        workflow_id: step.workflowId,
        acknowledged: true,
        ...(step.principalId === undefined ? {} : { principal_id: step.principalId }),
        ...options,
        pipeline: { accept_discovered: pipeline.accept_discovered, steps: rest },
      },
      dedupe_key: `redteam:${stage}:${step.workflowId}`,
      priority: 10,
      max_attempts: 1,
      lease_seconds: 1800,
    }
  );
  return { accepted_surfaces: accepted, next_stage: stage };
}
