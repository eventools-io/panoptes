// Active red-team checks: queueing a run and reviewing the candidate findings it records.
//
// The scanner proves a weakness and stores a candidate. A candidate is not a finding: it enters
// the PTaaS finding lifecycle only through `redteam.finding_review` with an explicit decision.
// Both operations are open to API tokens as well as signed-in people, so an automation agent can
// run the same workflow. A token acts for its owner and is accepted for execution only while
// that owner is an active administrator.

import { createHash } from 'node:crypto';
import {
  PanoptesError,
  REDTEAM_ASSESSMENT_STAGES,
  redteamActiveInputSchema,
  redteamAssessmentInputSchema,
  REDTEAM_REVIEW_NOTE_MAX,
  redteamAssessmentPlan,
  redteamCrawlInputSchema,
  redteamForbiddenTemplateProfiles,
  redteamRecords,
  redteamUnenforceableTemplateClasses,
  redteamTemplatesInputSchema,
  type RedteamRequester,
  type RedteamTemplateProfile,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  actorAllows,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  encodeCursor,
  storedTextSchema,
  type HandlerCtx,
} from './define.js';
import { fileFinding } from './findings.js';
import {
  redteamCheckReviewAfter,
  redteamFindingFromRow,
  redteamFindingSchema,
  redteamWorkflowFromRow,
  redteamWorkflowSchema,
} from './redteam.js';
import { REDTEAM_ACTIVE, REDTEAM_CRAWL, REDTEAM_TEMPLATES, enqueueScanJob } from './scan-queue.js';

const uuid = z.guid();
const workflowRow = redteamRecords.redteam_workflows.row;
const findingRow = redteamRecords.redteam_findings.row;
const checkRow = redteamRecords.redteam_checks.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;

/**
 * Admits the caller to red-team execution: an active administrator, or an API token with the
 * run scope whose owner is one. No token can hold the admin scope, so the run scope of a token
 * that an administrator issued is the delegation, and the workflow's own consent (offensive
 * mode with the acknowledgement, which only an administrator can give in a session) decides
 * where it applies. Import, release and telemetry tokens are refused. Revoking the token, or
 * disabling or demoting its owner, ends the authority with the next call. Returns the account
 * that answers for the run. The platform itself is refused: a run without a named requester has
 * nobody to answer for its traffic, and nothing could end its authority.
 */
export async function requireRedteamOperator(ctx: HandlerCtx): Promise<string> {
  const actor = ctx.actor;
  const refuse = (): never => {
    throw new PanoptesError(
      'forbidden',
      'Active red-team execution requires an active administrator, or an API token with the run scope that one owns.'
    );
  };
  if (actor.kind === 'system') return refuse();
  if (actor.kind === 'account' && !actor.scopes.includes('admin')) refuse();
  if (
    actor.kind === 'token' &&
    (!actorAllows(actor, 'run') || actor.ci !== undefined || actor.collector !== undefined)
  )
    refuse();
  const accountId = actor.kind === 'account' ? actor.id : actor.ownerAccountId;
  const [account] = await ctx.db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts where id = ${accountId} for share`;
  if (account?.active !== true) refuse();
  return accountId;
}

async function lockWorkflow(db: TransactionSql, id: string) {
  const [row] = await db`select * from redteam_workflows where id = ${id} for update`;
  if (!row) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
  return workflowRow.parse(row);
}

interface RunSelection {
  readonly workflow_id: string;
  readonly surface_ids?: readonly string[] | undefined;
  readonly principal_id?: string | undefined;
  readonly profiles?: readonly RedteamTemplateProfile[] | undefined;
}

/** Checks everything about a run that can be known before the scanner starts it. */
async function admitActiveRun(db: TransactionSql, input: RunSelection) {
  const workflow = await lockWorkflow(db, input.workflow_id);
  if (!workflow.write_acknowledged)
    throw new PanoptesError('invalid_input', 'Active tests are not acknowledged on this workflow.');
  if (workflow.execution_mode !== 'offensive')
    throw new PanoptesError(
      'invalid_input',
      'Active checks need the offensive execution mode on this workflow.'
    );
  if (
    input.profiles !== undefined &&
    redteamForbiddenTemplateProfiles(input.profiles, workflow.forbidden_classes).length > 0
  )
    throw new PanoptesError(
      'invalid_input',
      'The engagement rules forbid the check class of a selected template profile.'
    );
  if (
    input.profiles !== undefined &&
    redteamUnenforceableTemplateClasses(workflow.forbidden_classes).length > 0
  )
    throw new PanoptesError(
      'invalid_input',
      'The workflow forbids a check class that a template run cannot honour.'
    );
  const [scope] = await db<{ count: number }[]>`
    select count(*)::int as count from redteam_scope_rules
    where workflow_id = ${workflow.id} and exclude = false`;
  if ((scope?.count ?? 0) === 0)
    throw new PanoptesError('invalid_input', 'Add an include scope rule before active checks.');
  if (input.surface_ids !== undefined) {
    const [found] = await db<{ count: number }[]>`
      select count(*)::int as count from redteam_surfaces
      where workflow_id = ${workflow.id} and id = any(${[...input.surface_ids]}::uuid[])
        and review_status not in ('pending', 'rejected')`;
    if (found?.count !== input.surface_ids.length)
      throw new PanoptesError(
        'not_found',
        'Every selected surface must belong to the workflow and be past review.'
      );
  }
  if (input.principal_id !== undefined) {
    const [principal] = await db<{ id: string }[]>`
      select id from redteam_principals
      where id = ${input.principal_id} and workflow_id = ${workflow.id}
        and authorization_ciphertext is not null`;
    if (!principal)
      throw new PanoptesError(
        'invalid_input',
        'The selected principal must belong to the workflow and hold a sealed authorization.'
      );
  }
  return workflow;
}

const scanJobSchema = z.object({
  id: uuid,
  kind: z.string(),
  state: z.string(),
  deduplicated: z.boolean(),
});

export const redteamActiveQueue = defineCapability({
  name: 'redteam.active_queue',
  title: 'Queue active red-team checks',
  description:
    'Queues one bounded run of the non-destructive active check catalog against the reviewed surfaces of an offensive-mode workflow. Proven weaknesses become candidates that wait for review. With include_timing, which is on unless the input says otherwise, a check may ask a database or a shell to wait three seconds and then five, once per statement, to prove an injection that shows nothing in the answer. Requires an active administrator, or an API token with the run scope that one owns, and acknowledgement.',
  scope: 'run',
  write: true,
  input: redteamActiveInputSchema,
  output: z.object({ workflow: redteamWorkflowSchema, scan_job: scanJobSchema }),
  // One run per workflow at a time: two runs would share, and so halve, one rate allowance
  // while doubling the load a person agreed to.
  handler: (ctx, input) => queueRun(ctx, REDTEAM_ACTIVE, input),
});

/**
 * Queues one job of a kind for a workflow and moves a planned workflow to testing. The dedupe
 * key allows one queued or running job of each kind per workflow. The job carries who asked for
 * it, so that the scanner can stop the run when that requester loses the authority.
 */
async function queueRun(
  ctx: HandlerCtx,
  kind: typeof REDTEAM_ACTIVE | typeof REDTEAM_CRAWL | typeof REDTEAM_TEMPLATES,
  input: RunSelection & Record<string, unknown>,
  selection: RunSelection = input
) {
  const accountId = await requireRedteamOperator(ctx);
  const workflow = await admitActiveRun(ctx.db, selection);
  const requester: RedteamRequester = {
    account_id: accountId,
    ...(ctx.actor.kind === 'token' ? { token_id: ctx.actor.id } : {}),
  };
  // The queue admits administrators and the platform. The caller was admitted above, by the
  // rule for active testing, and the job names that caller as its requester.
  const job = await enqueueScanJob(
    { db: ctx.db, actor: { kind: 'system' }, now: ctx.now() },
    {
      kind,
      payload: { ...input, requested_by: requester },
      dedupe_key: `${kind.replace('.', ':')}:${workflow.id}`,
      priority: 10,
      max_attempts: 1,
      lease_seconds: 1800,
    }
  );
  // An assessment that runs its active stage again holds a place of its own for each round.
  // One active run per workflow includes those rounds: read after the insert, so that a round
  // that is queued at the same moment is seen by one of the two.
  if (kind === REDTEAM_ACTIVE && !job.deduplicated) {
    const [round] = await ctx.db<{ id: string }[]>`
      select id from scan_jobs
      where kind = ${REDTEAM_ACTIVE} and state in ('queued', 'claimed')
        and dedupe_key like ${`redteam:active:${workflow.id}:round:%`} limit 1`;
    if (round !== undefined)
      throw new PanoptesError(
        'conflict',
        'An assessment is running its active stage again for this workflow. Queue active checks when it has finished.'
      );
  }
  const [saved] = await ctx.db`
    update redteam_workflows set stage = case when stage = 'planned' then 'testing' else stage end,
      updated_at = ${ctx.now()} where id = ${workflow.id} returning *`;
  return { workflow: redteamWorkflowFromRow(saved), scan_job: job };
}

export const redteamCrawlQueue = defineCapability({
  name: 'redteam.crawl_queue',
  title: 'Queue a red-team crawl',
  description:
    'Queues one bounded crawl of the in-scope origins of an offensive-mode workflow with the bundled katana crawler. Every request passes the scope-enforcing proxy and no form is submitted. Endpoints it finds are stored as surfaces that wait for review. Requires an active administrator, or an API token with the run scope that one owns, and acknowledgement.',
  scope: 'run',
  write: true,
  input: redteamCrawlInputSchema,
  output: z.object({ workflow: redteamWorkflowSchema, scan_job: scanJobSchema }),
  handler: (ctx, input) => queueRun(ctx, REDTEAM_CRAWL, input),
});

export const redteamTemplatesQueue = defineCapability({
  name: 'redteam.templates_queue',
  title: 'Queue red-team template checks',
  description:
    'Queues one bounded run of bundled nuclei templates (exposures, misconfiguration, known vulnerabilities, default sign-ins or fuzzing) against the in-scope origins of an offensive-mode workflow. Every request passes the scope-enforcing proxy. The dast profile sends the fuzzing payloads of the upstream templates, which include delays and OR conditions; leave it out where a GET request can change data. Matches are stored as candidates that wait for review. Requires an active administrator, or an API token with the run scope that one owns, and acknowledgement.',
  scope: 'run',
  write: true,
  input: redteamTemplatesInputSchema,
  output: z.object({ workflow: redteamWorkflowSchema, scan_job: scanJobSchema }),
  handler: (ctx, input) => queueRun(ctx, REDTEAM_TEMPLATES, input),
});

export const redteamAssessmentQueue = defineCapability({
  name: 'redteam.assessment_queue',
  title: 'Queue an autonomous red-team assessment',
  description:
    'Queues the whole chain for an offensive-mode workflow with one acknowledgement: a crawl, then active checks, then template checks, in that order, each as a bounded job that passes the admission gate for every request. With accept_discovered, in-scope endpoints a stage finds are accepted as surfaces and tested by the following stages; without it they wait for review. The template stage runs the exposures, misconfiguration and dast profiles unless profiles says otherwise; dast sends upstream fuzzing payloads with delays and OR conditions. The active stage sends its own delay payloads unless include_timing is false. Everything the stages find waits for review. Requires an active administrator, or an API token with the run scope that one owns, and acknowledgement.',
  scope: 'run',
  write: true,
  input: redteamAssessmentInputSchema,
  output: z.object({
    workflow: redteamWorkflowSchema,
    scan_job: scanJobSchema,
    stages: z.array(z.enum(REDTEAM_ASSESSMENT_STAGES)),
  }),
  async handler(ctx, input) {
    const plan = redteamAssessmentPlan(input);
    const kind =
      plan.first.stage === 'crawl'
        ? REDTEAM_CRAWL
        : plan.first.stage === 'active'
          ? REDTEAM_ACTIVE
          : REDTEAM_TEMPLATES;
    const queued = await queueRun(
      ctx,
      kind,
      { ...plan.first.payload, workflow_id: input.workflow_id },
      {
        workflow_id: input.workflow_id,
        principal_id: input.principal_id,
        ...(plan.stages.includes('templates') ? { profiles: input.profiles } : {}),
      }
    );
    // The job that already holds this stage's place carries no pipeline, so returning it would
    // promise a chain that nothing will run.
    if (queued.scan_job.deduplicated)
      throw new PanoptesError(
        'conflict',
        `A ${plan.first.stage} run is already queued or running for this workflow. Queue the assessment when it has finished.`
      );
    return { ...queued, stages: plan.stages };
  },
});

export const redteamFindingReview = defineCapability({
  name: 'redteam.finding_review',
  title: 'Review a candidate red-team finding',
  description:
    'Accepts or rejects a candidate that an active-testing lane recorded. Accepting files it into the linked PTaaS finding lifecycle; rejecting leaves no finding. A decided candidate cannot be decided again. Agent drafts are not reviewed here.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    id: uuid,
    decision: z.enum(['accepted', 'rejected']),
    note: storedTextSchema(0, REDTEAM_REVIEW_NOTE_MAX).optional(),
  }),
  output: z.object({ finding: redteamFindingSchema }),
  async handler(ctx, input) {
    const [existing] =
      await ctx.db`select * from redteam_findings where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'No red-team finding has this ID.');
    const candidate = findingRow.parse(existing);
    // A draft that a model agent wrote is reviewed by a signed-in person through the agent
    // review operation. This operation must not be a second door to it.
    if (candidate.agent_run_id !== null)
      throw new PanoptesError(
        'invalid_input',
        'This finding is an agent draft. Review it with the agent review of its run.'
      );
    if (candidate.review_status !== 'pending') {
      if (candidate.review_status !== input.decision)
        throw new PanoptesError('conflict', 'Only a pending candidate can be reviewed.');
      // The same decision again is a retry, or a second reviewer who agrees. Their note is
      // kept as evidence unless this exact note is already there, so a reply of success never
      // stands for a note that was dropped.
      const repeated =
        input.note === undefined || input.note.length === 0
          ? null
          : `Candidate ${input.decision} in review: ${input.note}`;
      if (repeated !== null) {
        const digest = createHash('sha256').update(repeated, 'utf8').digest('hex');
        await ctx.db`
          insert into redteam_evidence
            (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256,
             created_at)
          select ${candidate.workflow_id}, ${candidate.check_id}, 'manual', ${repeated},
            ${ctx.db.json({ redteam_finding_id: candidate.id, decision: input.decision, reviewed_by_kind: ctx.actor.kind })},
            '{}'::jsonb, ${digest}, ${ctx.now()}
          where not exists (
            select 1 from redteam_evidence
            where workflow_id = ${candidate.workflow_id} and digest_sha256 = ${digest}
              and request_meta ->> 'redteam_finding_id' = ${candidate.id})`;
      }
      return { finding: redteamFindingFromRow(existing) };
    }
    const now = ctx.now();
    const workflow = await lockWorkflow(ctx.db, candidate.workflow_id);
    let check: z.output<typeof checkRow> | null = null;
    if (candidate.check_id !== null) {
      const [row] = await ctx.db`
        select * from redteam_checks
        where id = ${candidate.check_id} and workflow_id = ${workflow.id} for update`;
      check = row === undefined ? null : checkRow.parse(row);
    }
    const note = input.note === undefined || input.note.length === 0 ? null : input.note;
    // The note is kept with the evidence, so it survives for a candidate that has no check.
    if (note !== null) {
      const summary = `Candidate ${input.decision} in review: ${note}`;
      await ctx.db`
        insert into redteam_evidence
          (workflow_id, check_id, kind, summary, request_meta, response_meta, digest_sha256, created_at)
        values
          (${workflow.id}, ${check?.id ?? null}, 'manual', ${summary},
           ${ctx.db.json({ redteam_finding_id: candidate.id, decision: input.decision, reviewed_by_kind: ctx.actor.kind })},
           '{}'::jsonb, ${createHash('sha256').update(summary, 'utf8').digest('hex')}, ${now})`;
    }
    if (input.decision === 'rejected') {
      const [saved] = await ctx.db`
        update redteam_findings set review_status = 'rejected', updated_at = ${now}
        where id = ${candidate.id} and review_status = 'pending' returning *`;
      if (!saved) throw new PanoptesError('conflict', 'The candidate review state changed.');
      if (check !== null) {
        // The check stays held while another candidate or an agent draft still waits on it.
        // Once nothing waits, the outcome does not depend on the order of the decisions: a
        // check with an accepted candidate is accepted, whichever candidate was decided last.
        const { review, accepted } = await redteamCheckReviewAfter(ctx.db, check.id, {
          findingId: candidate.id,
        });
        // A check with an accepted candidate keeps its note, also while another review still
        // waits, unless the reviewer wrote one.
        await ctx.db`
          update redteam_checks set
            review_status = ${review},
            note = ${note ?? (accepted ? check.note : 'A reviewer rejected the active check candidate.')},
            updated_at = ${now}
          where id = ${check.id} and review_status = 'pending'`;
      }
      return { finding: redteamFindingFromRow(saved) };
    }
    let surface: z.output<typeof surfaceRow> | null = null;
    if (candidate.surface_id !== null) {
      const [row] = await ctx.db`
        select * from redteam_surfaces
        where id = ${candidate.surface_id} and workflow_id = ${workflow.id}`;
      surface = row === undefined ? null : surfaceRow.parse(row);
    }
    // The asset key is derived from the candidate, so a retried accept reuses the same asset.
    const assetKey = `redteam:${workflow.id}:${candidate.id}`;
    const [asset] = await ctx.db`
      insert into assets (kind, key, name, first_seen_at, last_seen_at)
      values ('runtime', ${assetKey}, ${candidate.title}, ${now}, ${now})
      on conflict (key) do update set name = excluded.name, last_seen_at = excluded.last_seen_at
      returning id`;
    if (!asset) throw new PanoptesError('internal', 'Failed to create the finding asset.');
    const reviewer = ctx.actor.kind === 'system' ? null : ctx.actor.id;
    const filed = await fileFinding(
      ctx.db,
      now,
      {
        source: 'pentest',
        rule_id: `redteam:${check?.check_class ?? 'manual'}`,
        asset_key: assetKey,
        severity: candidate.severity,
        title: candidate.title,
        anchor: surface?.location,
        ref: workflow.source_branch ?? undefined,
        location: {
          redteam_workflow_id: workflow.id,
          ...(check === null ? {} : { redteam_check_id: check.id }),
          ...(surface === null ? {} : { redteam_surface_id: surface.id }),
        },
        evidence: {
          redteam_workflow_id: workflow.id,
          engagement_id: workflow.engagement_id,
          redteam_finding_id: candidate.id,
          ...(check === null ? {} : { redteam_check_id: check.id }),
          ...(surface === null ? {} : { redteam_surface_id: surface.id }),
          review_status: 'accepted',
          reviewed_by: reviewer,
          reviewed_by_kind: ctx.actor.kind,
        },
        description: candidate.reproduction,
        remediation: candidate.remediation,
      },
      true
    );
    const [saved] = await ctx.db`
      update redteam_findings set review_status = 'accepted', finding_id = ${filed.filed.id},
        updated_at = ${now}
      where id = ${candidate.id} and review_status = 'pending' returning *`;
    if (!saved) throw new PanoptesError('conflict', 'The candidate review state changed.');
    if (check !== null) {
      // The check has a finding now. Its review stays open while another candidate or an
      // agent draft of the same check still waits for a decision.
      const [waiting] = await ctx.db<{ held: boolean }[]>`
        select (
          exists (select 1 from redteam_findings
            where check_id = ${check.id} and id <> ${candidate.id} and review_status = 'pending')
          or exists (select 1 from redteam_agent_runs
            where check_id = ${check.id} and review_status = 'pending')
        ) as held`;
      await ctx.db`
        update redteam_checks set status = 'finding', finding_id = ${filed.filed.id},
          review_status = ${waiting?.held === true ? 'pending' : 'accepted'},
          note = ${note ?? check.note}, updated_at = ${now}
        where id = ${check.id}`;
    }
    return { finding: redteamFindingFromRow(saved) };
  },
});

const candidateCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const redteamCandidateList = defineCapability({
  name: 'redteam.candidate_list',
  title: 'List red-team candidates that wait for review',
  description:
    'Lists the candidates that the active-testing lanes recorded for a workflow and that still wait for review, oldest first, in pages, with the number that wait in all. Decided candidates and agent drafts are not listed. Review one with redteam.finding_review.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    workflow_id: uuid,
    limit: z.int().min(1).max(200).default(50),
    cursor: candidateCursorSchema.optional(),
  }),
  output: z.object({
    candidates: z.array(redteamFindingSchema),
    next_cursor: z.string().nullable(),
    waiting: z.int().min(0),
  }),
  async handler(ctx, input) {
    const [workflow] = await ctx.db`
      select id from redteam_workflows where id = ${input.workflow_id}`;
    if (!workflow) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
    const [rows, [total]] = await Promise.all([
      ctx.db<(z.output<typeof findingRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_findings
        where workflow_id = ${input.workflow_id} and review_status = 'pending'
          and agent_run_id is null
          ${
            input.cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) > (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
          }
        order by created_at, id limit ${input.limit + 1}`,
      ctx.db<{ count: number }[]>`
        select count(*)::int as count from redteam_findings
        where workflow_id = ${input.workflow_id} and review_status = 'pending'
          and agent_run_id is null`,
    ]);
    const page = rows.slice(0, input.limit);
    const last = page.at(-1);
    return {
      candidates: page.map((row) => redteamFindingFromRow(row)),
      next_cursor:
        rows.length > input.limit && last !== undefined
          ? encodeCursor([last.stamp, last.id])
          : null,
      waiting: total?.count ?? 0,
    };
  },
});

export const redteamActiveCapabilities = [
  redteamAssessmentQueue,
  redteamActiveQueue,
  redteamCrawlQueue,
  redteamTemplatesQueue,
  redteamCandidateList,
  redteamFindingReview,
] as const;
