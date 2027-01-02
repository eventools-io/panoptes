import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import type { RedteamPipeline } from '@panoptes/core';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import { continuePipeline, skipStage, withPipeline, type PipelineStep } from './pipeline.js';

const STEPS: RedteamPipeline['steps'] = [
  { stage: 'templates', profiles: ['exposures'], include_mutating: false, max_requests: 900 },
];

async function seed(owner: Sql): Promise<{ workflowId: string; accountId: string }> {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic chain', 'Example', 'gray_box', 'Northwind Ledger range') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, rate_limit, write_acknowledged,
       execution_mode, auto_advance)
    values
      (${engagement!.id}, 'Chain workflow', 'internal', 'local', 'https://app.example.test', 100,
       true, 'offensive', false) returning id`;
  const [account] = await owner<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values (${`${randomUUID()}@example.com`}, 'Synthetic operator', 'admin') returning id`;
  return { workflowId: workflow!.id, accountId: account!.id };
}

async function stageJob(owner: Sql, workflowId: string, state: string): Promise<string> {
  const [row] = await owner<{ id: string }[]>`
    insert into scan_jobs (kind, payload, state, max_attempts, lease_seconds)
    values ('redteam.active', ${owner.json({ workflow_id: workflowId })}, ${state}, 1, 1800)
    returning id`;
  return row!.id;
}

async function pending(owner: Sql, workflowId: string): Promise<string> {
  const [row] = await owner<{ id: string }[]>`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, params, source, review_status)
    values (${workflowId}, ${`chain-${randomUUID()}`}, 'route', '/reports', 'GET', 'unknown',
      '[]'::jsonb, 'active-discovery', 'pending') returning id`;
  return row!.id;
}

async function outcome(owner: Sql, workflowId: string) {
  const [surface] = await owner<{ review_status: string }[]>`
    select review_status from redteam_surfaces where workflow_id = ${workflowId}`;
  const queued = await owner<{ kind: string; dedupe_key: string }[]>`
    select kind, dedupe_key from scan_jobs
    where state = 'queued' and payload ->> 'workflow_id' = ${workflowId} order by kind`;
  const notes = await owner<{ summary: string }[]>`
    select summary from redteam_evidence
    where workflow_id = ${workflowId} and request_meta ->> 'assessment' = 'true'
    order by created_at, id`;
  return {
    surface: surface?.review_status,
    queued: queued.map((row) => row.kind),
    notes: notes.map((row) => row.summary),
  };
}

describe('red-team assessment chain', () => {
  it('hands nothing on from a stage that was interrupted or lost its job', () =>
    withScannerTestDb(async (scanner, owner) => {
      const interrupted =
        'The assessment ended at the active stage: The job was cancelled. The templates stage did not run.';
      for (const lost of ['aborted', 'failed', 'gone'] as const) {
        const { workflowId, accountId } = await seed(owner);
        const discovered = [await pending(owner, workflowId)];
        const stop = new AbortController();
        if (lost === 'aborted') stop.abort();
        const step: PipelineStep = {
          workflowId,
          stage: 'active',
          principalId: undefined,
          requester: { account_id: accountId },
          pipeline: { accept_discovered: true, steps: STEPS },
          discovered,
          now: new Date(),
          signal: stop.signal,
          jobId:
            lost === 'gone'
              ? randomUUID()
              : await stageJob(owner, workflowId, lost === 'failed' ? 'failed' : 'claimed'),
        };
        expect(await continuePipeline(scanner, step), lost).toEqual({
          accepted_surfaces: 0,
          next_stage: null,
        });
        // Nothing of the handoff was committed: the surface still waits, nothing is queued.
        expect(await outcome(owner, workflowId), lost).toEqual({
          surface: 'pending',
          queued: [],
          notes: [interrupted],
        });
      }
      // The same stage, still holding its job, accepts and hands on.
      const { workflowId, accountId } = await seed(owner);
      const discovered = [await pending(owner, workflowId)];
      expect(
        await continuePipeline(scanner, {
          workflowId,
          stage: 'active',
          principalId: undefined,
          requester: { account_id: accountId },
          pipeline: { accept_discovered: true, steps: STEPS, active_rounds: 2 },
          discovered,
          now: new Date(),
          signal: new AbortController().signal,
          jobId: await stageJob(owner, workflowId, 'claimed'),
        })
      ).toEqual({ accepted_surfaces: 1, next_stage: 'templates' });
      expect(await outcome(owner, workflowId)).toMatchObject({
        surface: 'accepted',
        queued: ['redteam.templates'],
      });
    }));

  it('does not queue the active stage beside a repeat round of another assessment', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, accountId } = await seed(owner);
      // Another assessment of this workflow runs its active stage again. The round holds a key
      // of its own, so the key of a first active run is free.
      const roundKey = `redteam:active:${workflowId}:round:1`;
      const [round] = await owner<{ id: string }[]>`
        insert into scan_jobs (kind, payload, state, dedupe_key, max_attempts, lease_seconds)
        values ('redteam.active', ${owner.json({ workflow_id: workflowId })}, 'queued',
          ${roundKey}, 1, 1800)
        returning id`;
      const crawlJob = async (): Promise<string> => {
        const [row] = await owner<{ id: string }[]>`
          insert into scan_jobs (kind, payload, state, max_attempts, lease_seconds)
          values ('redteam.crawl', ${owner.json({ workflow_id: workflowId })}, 'claimed', 1, 1800)
          returning id`;
        return row!.id;
      };
      const handOff = async () =>
        continuePipeline(scanner, {
          workflowId,
          stage: 'crawl',
          principalId: undefined,
          requester: { account_id: accountId },
          pipeline: {
            accept_discovered: false,
            steps: [
              {
                stage: 'active',
                coverage: 'full',
                include_mutating: false,
                include_timing: true,
                max_requests: 300,
              },
              ...STEPS,
            ],
          },
          discovered: [],
          now: new Date(),
          signal: new AbortController().signal,
          jobId: await crawlJob(),
        });
      const activeJobs = () =>
        owner<{ dedupe_key: string | null; state: string }[]>`
          select dedupe_key, state from scan_jobs
          where kind = 'redteam.active' and payload ->> 'workflow_id' = ${workflowId}
          order by created_at, id`;
      for (const state of ['queued', 'claimed']) {
        await owner`update scan_jobs set state = ${state} where id = ${round!.id}`;
        expect(await handOff(), state).toEqual({ accepted_surfaces: 0, next_stage: null });
        // One active run per workflow includes the round: no second active job was left.
        expect(await activeJobs(), state).toEqual([{ dedupe_key: roundKey, state }]);
      }
      const notes = (await outcome(owner, workflowId)).notes;
      expect(notes).toHaveLength(2);
      for (const text of notes)
        expect(text).toBe(
          'The assessment ended at the crawl stage: A run of the next stage was already queued or running for this workflow. The active and templates stages did not run.'
        );
      // Once the round has finished, the same handoff queues the active stage.
      await owner`update scan_jobs set state = 'done' where id = ${round!.id}`;
      expect(await handOff()).toEqual({ accepted_surfaces: 0, next_stage: 'active' });
      expect((await activeJobs()).map((job) => [job.dedupe_key, job.state])).toEqual([
        [roundKey, 'done'],
        [`redteam:active:${workflowId}`, 'queued'],
      ]);
    }));

  it('rolls the whole handoff back when the job is interrupted while it is made', () =>
    withScannerTestDb(async (scanner, owner) => {
      // A signal that is raised after it was read a number of times: the first check of the
      // handoff reads it twice, so a later reading falls inside the transaction.
      const raisedAfter = (reads: number): AbortSignal => {
        let seen = 0;
        return {
          get aborted() {
            seen += 1;
            return seen > reads;
          },
        } as AbortSignal;
      };
      const cancelled = (stage: string, left: string): string =>
        `The assessment ended at the ${stage} stage: The job was cancelled.${left}`;
      for (const [steps, again, left] of [
        // The last stage of an assessment: nothing is queued, only accepted.
        [[], undefined, ''],
        // A stage with a successor.
        [STEPS, undefined, ' The templates stage did not run.'],
        // The active stage that would run again for what it accepted.
        [
          STEPS,
          { coverage: 'full', include_mutating: false, include_timing: true, max_requests: 300 },
          ' The templates stage did not run.',
        ],
      ] as const)
        for (const reads of [2, 3]) {
          const { workflowId, accountId } = await seed(owner);
          const discovered = [await pending(owner, workflowId)];
          const result = await continuePipeline(scanner, {
            workflowId,
            stage: 'active',
            principalId: undefined,
            requester: { account_id: accountId },
            pipeline: { accept_discovered: true, steps: [...steps] },
            discovered,
            now: new Date(),
            signal: raisedAfter(reads),
            jobId: await stageJob(owner, workflowId, 'claimed'),
            ...(again === undefined ? {} : { again }),
          });
          expect(result, `${left} ${reads}`).toEqual({ accepted_surfaces: 0, next_stage: null });
          // The acceptance, the notes of the handoff and the queued job are all undone.
          expect(await outcome(owner, workflowId), `${left} ${reads}`).toEqual({
            surface: 'pending',
            queued: [],
            notes: [cancelled('active', left)],
          });
        }
    }));

  it('binds a queued stage to the job that queued it, and runs it only when that job finished', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, accountId } = await seed(owner);
      const parentOf = async (): Promise<unknown> => {
        const [row] = await owner<{ parent: string | null }[]>`
          select payload -> 'pipeline' ->> 'parent_job' as parent from scan_jobs
          where state = 'queued' and kind = 'redteam.templates'
            and payload ->> 'workflow_id' = ${workflowId}`;
        return row?.parent ?? null;
      };
      const step = async (): Promise<PipelineStep> => ({
        workflowId,
        stage: 'active',
        principalId: undefined,
        requester: { account_id: accountId },
        pipeline: { accept_discovered: false, steps: STEPS },
        discovered: [],
        now: new Date(),
        jobId: await stageJob(owner, workflowId, 'claimed'),
      });
      // The successor names the job of the stage that queued it.
      const handing = await step();
      await continuePipeline(scanner, handing);
      expect(await parentOf()).toBe(handing.jobId);
      await owner`delete from scan_jobs where kind = 'redteam.templates'`;
      // A stage that could not start fails its own job and the chain goes on all the same,
      // so its successor is not bound to it.
      await skipStage(scanner, await step());
      expect(await parentOf()).toBeNull();

      const ran = async (
        parent: string | undefined
      ): Promise<{ result: string; calls: number }> => {
        let calls = 0;
        const result = await withPipeline(
          scanner,
          {
            workflowId,
            stage: 'templates',
            principalId: undefined,
            requester: { account_id: accountId },
            pipeline: {
              accept_discovered: false,
              steps: [],
              ...(parent === undefined ? {} : { parent_job: parent }),
            },
            parentWaitMs: 700,
          },
          () => {
            calls += 1;
            return Promise.resolve('ran');
          }
        ).catch((error: unknown) => (error as Error).message);
        return { result, calls };
      };
      // A stage without a parent, and one whose parent finished, run.
      expect(await ran(undefined)).toEqual({ result: 'ran', calls: 1 });
      expect(await ran(await stageJob(owner, workflowId, 'done'))).toEqual({
        result: 'ran',
        calls: 1,
      });
      // A parent that failed or was interrupted, one that is gone, one that went back to the
      // queue and one that is still claimed when the wait ends did not finish. The stage
      // sends nothing and the chain ends with a note.
      const unfinished = [
        await stageJob(owner, workflowId, 'failed'),
        randomUUID(),
        await stageJob(owner, workflowId, 'queued'),
        await stageJob(owner, workflowId, 'claimed'),
      ];
      for (const parent of unfinished)
        expect(await ran(parent), parent).toEqual({
          result: 'The stage before this one did not finish.',
          calls: 0,
        });
      const notes = await owner<{ summary: string }[]>`
        select summary from redteam_evidence
        where workflow_id = ${workflowId} and summary like '%did not finish.%'`;
      expect(notes).toHaveLength(unfinished.length);
      expect(notes[0]?.summary).toContain(
        'The assessment ended at the templates stage: The stage before this one did not finish.'
      );
      // A parent that is settled a moment after its successor was claimed.
      const settling = await stageJob(owner, workflowId, 'claimed');
      const settle = new Promise<void>((resolve) => {
        setTimeout(() => {
          void owner`update scan_jobs set state = 'done' where id = ${settling}`.then(() =>
            resolve()
          );
        }, 150);
      });
      expect(await ran(settling)).toEqual({ result: 'ran', calls: 1 });
      await settle;
    }));

  it('ends the chain when the place of the round it needs is taken by another assessment', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, accountId } = await seed(owner);
      const discovered = [await pending(owner, workflowId)];
      // Another assessment of the same workflow holds round 1 of the active stage.
      await owner`
        insert into scan_jobs (kind, payload, dedupe_key, max_attempts, lease_seconds)
        values ('redteam.active', ${owner.json({ workflow_id: workflowId })},
          ${`redteam:active:${workflowId}:round:1`}, 1, 1800)`;
      const result = await continuePipeline(scanner, {
        workflowId,
        stage: 'active',
        principalId: undefined,
        requester: { account_id: accountId },
        pipeline: { accept_discovered: true, steps: STEPS },
        discovered,
        now: new Date(),
        again: {
          coverage: 'full',
          include_mutating: false,
          include_timing: true,
          max_requests: 300,
        },
      });
      // The round was not queued for this chain, so the chain does not move on to the
      // templates either: the surfaces it accepted would go untested by its active stage.
      expect(result).toEqual({ accepted_surfaces: 1, next_stage: null });
      const after = await outcome(owner, workflowId);
      expect(after.queued).toEqual(['redteam.active']);
      expect(after.notes.at(-1)).toBe(
        'The assessment ended at the active stage: A run of the next stage was already queued or running for this workflow. The templates stage did not run.'
      );
    }));
});
