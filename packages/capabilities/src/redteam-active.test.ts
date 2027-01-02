import { randomUUID } from 'node:crypto';
import { REDTEAM_REVIEW_NOTE_MAX } from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import { redteamCapabilities } from './redteam.js';
import { redteamActiveCapabilities } from './redteam-active.js';
import { NOW, auditRows, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';
import { authenticateToken } from './tokens.js';
import { invoke } from './index.js';

const capabilities = [...redteamCapabilities, ...redteamActiveCapabilities];

function call(db: Sql, actor: Actor, name: string, input: unknown) {
  return invokeWith(capabilities, { ...ctxFor(db, actor) }, name, input);
}

async function seed(owner: Sql, options: { mode?: string; acknowledged?: boolean } = {}) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic active capability', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, base_url, write_acknowledged, execution_mode, stage)
    values
      (${engagement!.id}, 'Active capability', 'internal', 'staging', 'https://example.test',
       ${options.acknowledged ?? true}, ${options.mode ?? 'offensive'}, 'planned') returning id`;
  const workflowId = workflow!.id;
  await owner`insert into redteam_scope_rules (workflow_id, pattern) values (${workflowId}, 'example.test')`;
  const [surface] = await owner<{ id: string }[]>`
    insert into redteam_surfaces
      (workflow_id, dedupe_key, kind, location, method, reach, params, source)
    values
      (${workflowId}, ${`active-${randomUUID()}`}, 'route', '/api/accounts', 'GET', 'anyone',
       ${owner.json([{ name: 'name', in: 'query', tags: [] }])}, 'test')
    returning id`;
  const [check] = await owner<{ id: string }[]>`
    insert into redteam_checks
      (workflow_id, surface_id, check_class, risk_score, priority, rationale, required_principals,
       auto_probe)
    values (${workflowId}, ${surface!.id}, 'sqli', 62, 'high', 'sqli: route anyone GET', 'none', 'none')
    returning id`;
  return { workflowId, surfaceId: surface!.id, checkId: check!.id };
}

async function candidate(
  owner: Sql,
  ids: { workflowId: string; surfaceId: string; checkId: string },
  title = 'SQL injection in GET /api/accounts (query parameter name)'
): Promise<string> {
  const [row] = await owner<{ id: string }[]>`
    insert into redteam_findings
      (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
       remediation, review_status)
    values
      (${ids.workflowId}, ${ids.checkId}, ${ids.surfaceId}, ${title}, 'high', 'confirmed',
       'Catalog panoptes-active-v1, technique sqli-error.', 'Synthetic impact.',
       'Synthetic remediation.', 'pending')
    returning id`;
  await owner`update redteam_checks set review_status = 'pending' where id = ${ids.checkId}`;
  return row!.id;
}

describe('active red-team capabilities', () => {
  it('offers both operations to automation agents as well as people', () => {
    for (const capability of redteamActiveCapabilities) {
      expect(capability.accountOnly).toBeUndefined();
      expect(exposedOverMcp(capability)).toBe(true);
    }
    expect(redteamActiveCapabilities.map((entry) => [entry.name, entry.scope])).toEqual([
      ['redteam.assessment_queue', 'run'],
      ['redteam.active_queue', 'run'],
      ['redteam.crawl_queue', 'run'],
      ['redteam.templates_queue', 'run'],
      ['redteam.candidate_list', 'read'],
      ['redteam.finding_review', 'triage'],
    ]);
  });

  it('queues one run per workflow for an active administrator or a run token one owns', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId, surfaceId } = await seed(owner);
      const adminId = await insertAccount(owner);
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      const input = { workflow_id: workflowId, acknowledged: true, surface_ids: [surfaceId] };
      const first = (await call(app, admin, 'redteam.active_queue', input)) as {
        workflow: { stage: string };
        scan_job: { id: string; kind: string; deduplicated: boolean };
      };
      expect(first.scan_job).toMatchObject({ kind: 'redteam.active', deduplicated: false });
      expect(first.workflow.stage).toBe('testing');
      const [queued] = await owner<
        { max_attempts: number; lease_seconds: number; payload: Record<string, unknown> }[]
      >`select max_attempts, lease_seconds, payload from scan_jobs where id = ${first.scan_job.id}`;
      expect(queued).toMatchObject({ max_attempts: 1, lease_seconds: 1800 });
      expect(queued?.payload).toMatchObject({
        workflow_id: workflowId,
        acknowledged: true,
        include_mutating: false,
        recheck: false,
        max_requests: 400,
      });
      const agent = tokenActor(randomUUID(), ['read', 'run'], { ownerAccountId: adminId });
      const second = (await call(app, agent, 'redteam.active_queue', input)) as {
        scan_job: { id: string; deduplicated: boolean };
      };
      expect(second.scan_job).toEqual({ ...first.scan_job, deduplicated: true });
      const [jobs] = await owner<{ count: number }[]>`
        select count(*)::int as count from scan_jobs where kind = 'redteam.active'`;
      expect(jobs?.count).toBe(1);
    }));

  it('admits a token exactly as an administrator can issue it, and no token can be issued admin', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const adminId = await insertAccount(owner);
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      // The invariant this design rests on: the admin scope cannot be given to a token.
      await expectCode(
        invoke(ctxFor(app, admin), 'tokens.create', {
          name: 'Synthetic agent',
          scopes: ['admin'],
          expires_in_days: 1,
        }),
        'invalid_input'
      );
      const issue = async (scopes: string[]): Promise<Actor> => {
        const created = (await invoke(ctxFor(app, admin), 'tokens.create', {
          name: `Synthetic agent ${scopes.join(' ')}`,
          scopes,
          expires_in_days: 1,
        })) as { token: string };
        return authenticateToken(app, created.token, NOW);
      };
      const agent = await issue(['read', 'triage', 'run']);
      const queued = (await invoke(ctxFor(app, agent), 'redteam.assessment_queue', {
        workflow_id: workflowId,
        acknowledged: true,
      })) as { stages: string[]; scan_job: { id: string } };
      expect(queued.stages).toEqual(['crawl', 'active', 'templates']);
      const [job] = await owner<{ payload: { requested_by: unknown } }[]>`
        select payload from scan_jobs where id = ${queued.scan_job.id}`;
      expect(job?.payload.requested_by).toEqual({
        account_id: adminId,
        token_id: (agent as { id: string }).id,
      });
      // Without the run scope the same administrator's token starts nothing.
      const reader = await issue(['read', 'triage']);
      const other = await seed(owner);
      await expectCode(
        invoke(ctxFor(app, reader), 'redteam.active_queue', {
          workflow_id: other.workflowId,
          acknowledged: true,
        }),
        'forbidden'
      );
      // The token's authority is its owner's: demoting the owner ends it with the next call.
      await owner`update accounts set role = 'member' where id = ${adminId}`;
      await expectCode(
        invoke(ctxFor(app, agent), 'redteam.active_queue', {
          workflow_id: other.workflowId,
          acknowledged: true,
        }),
        'forbidden'
      );
    }));

  it('refuses every caller that is not an active administrator or acting for one', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const input = { workflow_id: workflowId, acknowledged: true };
      const adminId = await insertAccount(owner);
      const triageId = await insertAccount(owner, { role: 'member' });
      const disabledId = await insertAccount(owner, { disabled: true });
      const demotedId = await insertAccount(owner, { role: 'member' });
      const refused: Actor[] = [
        { kind: 'account', id: triageId, scopes: ['read', 'triage', 'run'] },
        { kind: 'account', id: disabledId, scopes: ['admin'] },
        // A token without the run scope, whoever owns it.
        tokenActor(randomUUID(), ['read', 'triage'], { ownerAccountId: adminId }),
        // A run token whose owner does not exist, is disabled, or is not an administrator.
        tokenActor(randomUUID(), ['read', 'triage', 'run']),
        tokenActor(randomUUID(), ['run'], { ownerAccountId: disabledId }),
        tokenActor(randomUUID(), ['run'], { ownerAccountId: demotedId }),
        tokenActor(randomUUID(), ['run'], { ownerAccountId: triageId }),
        // A token issued for imports, release checks or telemetry is not a delegation to test.
        {
          ...tokenActor(randomUUID(), ['run'], { ownerAccountId: adminId }),
          collector: 'ledger-api',
        } as Actor,
        // The platform itself: a run needs a named requester who answers for its traffic.
        { kind: 'system' },
      ];
      for (const actor of refused)
        await expectCode(call(app, actor, 'redteam.active_queue', input), 'forbidden');
      for (const name of [
        'redteam.crawl_queue',
        'redteam.templates_queue',
        'redteam.assessment_queue',
      ])
        await expectCode(call(app, { kind: 'system' }, name, input), 'forbidden');
      const [jobs] = await owner<{ count: number }[]>`
        select count(*)::int as count from scan_jobs where kind = 'redteam.active'`;
      expect(jobs?.count).toBe(0);
      const denied = (await auditRows(owner)).filter(
        (row) => row.capability === 'redteam.active_queue'
      );
      expect(denied.length).toBe(refused.length);
      expect(denied.every((row) => row.outcome === 'denied')).toBe(true);
    }));

  it('refuses a run without acknowledgement, offensive mode, scope or valid selections', () =>
    withRuntimeTestDb(async (app, owner) => {
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const ready = await seed(owner);
      await expectCode(
        call(app, admin, 'redteam.active_queue', { workflow_id: ready.workflowId }),
        'invalid_input'
      );
      await expectCode(
        call(app, admin, 'redteam.active_queue', {
          workflow_id: ready.workflowId,
          acknowledged: true,
          surface_ids: [randomUUID()],
        }),
        'not_found'
      );
      await expectCode(
        call(app, admin, 'redteam.active_queue', {
          workflow_id: ready.workflowId,
          acknowledged: true,
          principal_id: randomUUID(),
        }),
        'invalid_input'
      );
      await owner`update redteam_surfaces set review_status = 'pending' where id = ${ready.surfaceId}`;
      await expectCode(
        call(app, admin, 'redteam.active_queue', {
          workflow_id: ready.workflowId,
          acknowledged: true,
          surface_ids: [ready.surfaceId],
        }),
        'not_found'
      );
      for (const options of [{ mode: 'hybrid' }, { acknowledged: false }]) {
        const { workflowId } = await seed(owner, options);
        await expectCode(
          call(app, admin, 'redteam.active_queue', { workflow_id: workflowId, acknowledged: true }),
          'invalid_input'
        );
      }
      const unscoped = await seed(owner);
      await owner`delete from redteam_scope_rules where workflow_id = ${unscoped.workflowId}`;
      await expectCode(
        call(app, admin, 'redteam.active_queue', {
          workflow_id: unscoped.workflowId,
          acknowledged: true,
        }),
        'invalid_input'
      );
      await expectCode(
        call(app, admin, 'redteam.active_queue', { workflow_id: randomUUID(), acknowledged: true }),
        'not_found'
      );
      const [jobs] = await owner<{ count: number }[]>`
        select count(*)::int as count from scan_jobs where kind = 'redteam.active'`;
      expect(jobs?.count).toBe(0);
    }));

  it('queues a crawl and a template run under the same admission, one of each at a time', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const adminId = await insertAccount(owner);
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      const agentId = randomUUID();
      const agent = tokenActor(agentId, ['run'], { ownerAccountId: adminId });
      const base = { workflow_id: workflowId, acknowledged: true };
      const crawl = (await call(app, agent, 'redteam.crawl_queue', base)) as {
        scan_job: { id: string; kind: string; deduplicated: boolean };
      };
      expect(crawl.scan_job).toMatchObject({ kind: 'redteam.crawl', deduplicated: false });
      const templates = (await call(app, admin, 'redteam.templates_queue', {
        ...base,
        profiles: ['exposures', 'dast'],
        max_requests: 500,
      })) as { scan_job: { id: string; kind: string } };
      expect(templates.scan_job.kind).toBe('redteam.templates');
      const again = (await call(app, admin, 'redteam.crawl_queue', { ...base, depth: 2 })) as {
        scan_job: { id: string; deduplicated: boolean };
      };
      expect(again.scan_job).toMatchObject({ id: crawl.scan_job.id, deduplicated: true });
      const queued = await owner<{ kind: string; payload: Record<string, unknown> }[]>`
        select kind, payload from scan_jobs where kind like 'redteam.%' order by kind`;
      // Each job names who asked for it: the scanner stops the run when that authority ends.
      expect(queued).toEqual([
        {
          kind: 'redteam.crawl',
          payload: {
            workflow_id: workflowId,
            acknowledged: true,
            depth: 3,
            max_requests: 1000,
            requested_by: { account_id: adminId, token_id: agentId },
          },
        },
        {
          kind: 'redteam.templates',
          payload: {
            workflow_id: workflowId,
            acknowledged: true,
            profiles: ['exposures', 'dast'],
            include_mutating: false,
            max_requests: 500,
            requested_by: { account_id: adminId },
          },
        },
      ]);
      // The requester and the pipeline are the platform's to set, never the caller's.
      for (const forged of [
        { requested_by: { account_id: adminId } },
        { pipeline: { accept_discovered: true, steps: [] } },
      ])
        for (const name of [
          'redteam.active_queue',
          'redteam.crawl_queue',
          'redteam.templates_queue',
          'redteam.assessment_queue',
        ])
          await expectCode(call(app, admin, name, { ...base, ...forged }), 'invalid_input');
      // Default sign-in templates send credentials; they need the explicit write opt-in.
      await expectCode(
        call(app, admin, 'redteam.templates_queue', { ...base, profiles: ['default-logins'] }),
        'invalid_input'
      );
      for (const bad of [
        { depth: 6 },
        { max_requests: 5001 },
        { acknowledged: false },
        { templates: ['x'] },
      ])
        await expectCode(
          call(app, admin, 'redteam.crawl_queue', { ...base, ...bad }),
          'invalid_input'
        );
      for (const bad of [
        { profiles: [] },
        { profiles: ['cves', 'cves'] },
        { profiles: ['made-up'] },
        { max_requests: 20_001 },
      ])
        await expectCode(
          call(app, admin, 'redteam.templates_queue', { ...base, ...bad }),
          'invalid_input'
        );
      // A profile whose whole class the engagement rules forbid is refused before it is queued.
      const ruled = await seed(owner);
      await owner`update redteam_workflows set forbidden_classes = array['known-vulns']
        where id = ${ruled.workflowId}`;
      const ruledBase = { workflow_id: ruled.workflowId, acknowledged: true };
      await expectCode(
        call(app, admin, 'redteam.templates_queue', {
          ...ruledBase,
          profiles: ['exposures', 'cves'],
        }),
        'invalid_input'
      );
      const allowed = (await call(app, admin, 'redteam.templates_queue', {
        ...ruledBase,
        profiles: ['exposures', 'dast'],
      })) as { scan_job: { kind: string } };
      expect(allowed.scan_job.kind).toBe('redteam.templates');
      const member: Actor = {
        kind: 'account',
        id: await insertAccount(owner, { role: 'member' }),
        scopes: ['read', 'triage', 'run'],
      };
      for (const name of ['redteam.crawl_queue', 'redteam.templates_queue'])
        await expectCode(call(app, member, name, base), 'forbidden');
      const hybrid = await seed(owner, { mode: 'hybrid' });
      for (const name of ['redteam.crawl_queue', 'redteam.templates_queue'])
        await expectCode(
          call(app, admin, name, { workflow_id: hybrid.workflowId, acknowledged: true }),
          'invalid_input'
        );
    }));

  it('queues an assessment as its first stage, carrying the stages that follow', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { workflowId } = await seed(owner);
      const adminId = await insertAccount(owner);
      const agentId = randomUUID();
      const agent = tokenActor(agentId, ['run'], { ownerAccountId: adminId });
      const base = { workflow_id: workflowId, acknowledged: true };
      const queued = (await call(app, agent, 'redteam.assessment_queue', {
        ...base,
        accept_discovered: true,
      })) as { stages: string[]; scan_job: { id: string; kind: string } };
      expect(queued.stages).toEqual(['crawl', 'active', 'templates']);
      expect(queued.scan_job.kind).toBe('redteam.crawl');
      const [job] = await owner<
        { payload: { pipeline: unknown; requested_by: unknown }; max_attempts: number }[]
      >`select payload, max_attempts from scan_jobs where id = ${queued.scan_job.id}`;
      expect(job?.max_attempts).toBe(1);
      expect(job?.payload.requested_by).toEqual({ account_id: adminId, token_id: agentId });
      // A stage that is already queued holds its place without a pipeline, so a second
      // assessment is refused instead of being reported as queued.
      await expectCode(call(app, agent, 'redteam.assessment_queue', base), 'conflict');
      const [crawls] = await owner<{ count: number }[]>`
        select count(*)::int as count from scan_jobs
        where kind = 'redteam.crawl' and payload ->> 'workflow_id' = ${workflowId}`;
      expect(crawls?.count).toBe(1);
      expect(job?.payload.pipeline).toEqual({
        accept_discovered: true,
        steps: [
          {
            stage: 'active',
            coverage: 'full',
            include_mutating: false,
            include_timing: true,
            max_requests: 2000,
          },
          {
            stage: 'templates',
            profiles: ['exposures', 'misconfiguration', 'dast'],
            include_mutating: false,
            max_requests: 3000,
          },
        ],
      });
      const testing = await seed(owner);
      const partial = (await call(app, agent, 'redteam.assessment_queue', {
        workflow_id: testing.workflowId,
        acknowledged: true,
        stages: ['templates', 'active'],
      })) as { stages: string[]; scan_job: { kind: string } };
      expect(partial.stages).toEqual(['active', 'templates']);
      expect(partial.scan_job.kind).toBe('redteam.active');
      // The same admission as each lane: role, consent, mode, scope and forbidden profiles.
      const member: Actor = {
        kind: 'account',
        id: await insertAccount(owner, { role: 'member' }),
        scopes: ['read', 'triage', 'run'],
      };
      await expectCode(call(app, member, 'redteam.assessment_queue', base), 'forbidden');
      const ruled = await seed(owner);
      await owner`update redteam_workflows set forbidden_classes = array['exposure']
        where id = ${ruled.workflowId}`;
      const ruledBase = { workflow_id: ruled.workflowId, acknowledged: true };
      await expectCode(call(app, agent, 'redteam.assessment_queue', ruledBase), 'invalid_input');
      // Without the template stage the forbidden profile does not matter.
      const crawlOnly = (await call(app, agent, 'redteam.assessment_queue', {
        ...ruledBase,
        stages: ['crawl', 'active'],
      })) as { stages: string[] };
      expect(crawlOnly.stages).toEqual(['crawl', 'active']);
      const hybrid = await seed(owner, { mode: 'hybrid' });
      await expectCode(
        call(app, agent, 'redteam.assessment_queue', {
          workflow_id: hybrid.workflowId,
          acknowledged: true,
        }),
        'invalid_input'
      );
    }));

  it('keeps a review note as evidence, also for a candidate without a check', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const [row] = await owner<{ id: string }[]>`
        insert into redteam_findings
          (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
           remediation, review_status)
        values
          (${ids.workflowId}, null, null, 'Git Configuration - Detect at https://example.test/.git/config',
           'medium', 'likely', 'Nuclei template git-config matched.', 'Synthetic impact.',
           'Synthetic remediation.', 'pending')
        returning id`;
      const reviewer = tokenActor(randomUUID(), ['read', 'triage']);
      // A note one character over the limit is refused; the longest note is kept whole.
      await expectCode(
        call(app, reviewer, 'redteam.finding_review', {
          id: row!.id,
          decision: 'rejected',
          note: 'n'.repeat(REDTEAM_REVIEW_NOTE_MAX + 1),
        }),
        'invalid_input'
      );
      const [longest] = await owner<{ id: string }[]>`
        insert into redteam_findings
          (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
           remediation, review_status)
        values
          (${ids.workflowId}, null, null, 'Synthetic candidate with a long note', 'low', 'likely',
           'Synthetic reproduction.', 'Synthetic impact.', 'Synthetic remediation.', 'pending')
        returning id`;
      const long = 'n'.repeat(REDTEAM_REVIEW_NOTE_MAX);
      await call(app, reviewer, 'redteam.finding_review', {
        id: longest!.id,
        decision: 'accepted',
        note: long,
      });
      const [kept] = await owner<{ summary: string }[]>`
        select summary from redteam_evidence
        where workflow_id = ${ids.workflowId} and request_meta ->> 'redteam_finding_id' = ${longest!.id}`;
      expect(kept?.summary).toBe(`Candidate accepted in review: ${long}`);
      await owner`delete from redteam_evidence where workflow_id = ${ids.workflowId}`;
      await call(app, reviewer, 'redteam.finding_review', {
        id: row!.id,
        decision: 'rejected',
        note: 'The path serves a public sample repository.',
      });
      const evidence = await owner<
        { kind: string; summary: string; check_id: string | null; request_meta: unknown }[]
      >`select kind, summary, check_id, request_meta from redteam_evidence
        where workflow_id = ${ids.workflowId}`;
      expect(evidence).toEqual([
        {
          kind: 'manual',
          summary: 'Candidate rejected in review: The path serves a public sample repository.',
          check_id: null,
          request_meta: {
            redteam_finding_id: row!.id,
            decision: 'rejected',
            reviewed_by_kind: 'token',
          },
        },
      ]);
    }));

  it('reviews lane candidates only, and keeps a check open while another candidate waits', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const reviewer = tokenActor(randomUUID(), ['read', 'triage']);
      // A draft that a model agent wrote has its own, account-only review. This operation is
      // not a second door to it, for a token or for anyone.
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs (workflow_id, role) values (${ids.workflowId}, 'recon')
        returning id`;
      const [draft] = await owner<{ id: string }[]>`
        insert into redteam_findings
          (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
           remediation, agent_run_id, review_status)
        values
          (${ids.workflowId}, ${ids.checkId}, ${ids.surfaceId}, 'Synthetic agent draft', 'high',
           'likely', 'Synthetic reproduction.', 'Synthetic impact.', 'Synthetic remediation.',
           ${run!.id}, 'pending')
        returning id`;
      for (const decision of ['accepted', 'rejected'])
        await expectCode(
          call(app, reviewer, 'redteam.finding_review', { id: draft!.id, decision }),
          'invalid_input'
        );
      const [untouched] = await owner<{ review_status: string; finding_id: string | null }[]>`
        select review_status, finding_id from redteam_findings where id = ${draft!.id}`;
      expect(untouched).toEqual({ review_status: 'pending', finding_id: null });
      await owner`delete from redteam_findings where id = ${draft!.id}`;
      // Two candidates of one check. Accepting the first files a finding; the check stays in
      // review until the second is decided as well.
      const first = await candidate(owner, ids);
      const second = await candidate(owner, ids, 'SQL injection in GET /api/accounts (second)');
      await call(app, reviewer, 'redteam.finding_review', { id: first, decision: 'accepted' });
      const state = async (): Promise<{ status: string; review_status: string }> =>
        (
          await owner<{ status: string; review_status: string }[]>`
            select status, review_status from redteam_checks where id = ${ids.checkId}`
        )[0]!;
      expect(await state()).toEqual({ status: 'finding', review_status: 'pending' });
      await call(app, reviewer, 'redteam.finding_review', { id: second, decision: 'accepted' });
      expect(await state()).toEqual({ status: 'finding', review_status: 'accepted' });
      // The outcome does not depend on the order of the decisions. One candidate accepted and
      // one rejected leaves the check accepted, whichever was decided last.
      for (const order of [
        ['accepted', 'rejected'],
        ['rejected', 'accepted'],
      ] as const) {
        const other = await seed(owner);
        const pair = [
          await candidate(owner, other, 'SQL injection in GET /api/accounts (query parameter a)'),
          await candidate(owner, other, 'SQL injection in GET /api/accounts (query parameter b)'),
        ];
        await call(app, reviewer, 'redteam.finding_review', { id: pair[0], decision: order[0] });
        await call(app, reviewer, 'redteam.finding_review', { id: pair[1], decision: order[1] });
        const [settled] = await owner<{ status: string; review_status: string }[]>`
          select status, review_status from redteam_checks where id = ${other.checkId}`;
        expect(settled, order.join(' then ')).toEqual({
          status: 'finding',
          review_status: 'accepted',
        });
      }
      // The same holds for a candidate and an agent draft of one check, whose review is
      // another operation: an accepted candidate keeps the check accepted when the draft is
      // rejected after it, and before it.
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      for (const draftFirst of [false, true]) {
        const mixed = await seed(owner);
        const lane = await candidate(owner, mixed);
        const [draftRun] = await owner<{ id: string }[]>`
          insert into redteam_agent_runs
            (workflow_id, check_id, surface_id, role, state, output, review_status)
          values (${mixed.workflowId}, ${mixed.checkId}, ${mixed.surfaceId}, 'hunt', 'done',
            ${owner.json({
              assessment: 'needs_evidence',
              summary: 'Synthetic draft',
              note: 'No finding is supported.',
              new_surfaces: [],
            })}, 'pending')
          returning id`;
        const accept = () =>
          call(app, reviewer, 'redteam.finding_review', { id: lane, decision: 'accepted' });
        const reject = () =>
          call(app, admin, 'redteam.agent_review', { id: draftRun!.id, decision: 'rejected' });
        await (draftFirst ? reject() : accept());
        const [between] = await owner<{ review_status: string }[]>`
          select review_status from redteam_checks where id = ${mixed.checkId}`;
        expect(between?.review_status, String(draftFirst)).toBe('pending');
        await (draftFirst ? accept() : reject());
        const [settled] = await owner<{ status: string; review_status: string }[]>`
          select status, review_status from redteam_checks where id = ${mixed.checkId}`;
        expect(settled, String(draftFirst)).toEqual({
          status: 'finding',
          review_status: 'accepted',
        });
      }
      // The other way round: the draft is accepted and the candidate rejected. While the
      // candidate waits, accepting the draft does not close the review of the check.
      for (const draftFirst of [true, false]) {
        const mixed = await seed(owner);
        const lane = await candidate(owner, mixed);
        const [draftRun] = await owner<{ id: string }[]>`
          insert into redteam_agent_runs
            (workflow_id, check_id, surface_id, role, state, output, review_status)
          values (${mixed.workflowId}, ${mixed.checkId}, ${mixed.surfaceId}, 'hunt', 'done',
            ${owner.json({
              assessment: 'needs_evidence',
              summary: 'Synthetic draft',
              note: 'No finding is supported.',
              new_surfaces: [],
            })}, 'pending')
          returning id`;
        const acceptDraft = () =>
          call(app, admin, 'redteam.agent_review', { id: draftRun!.id, decision: 'accepted' });
        const rejectCandidate = () =>
          call(app, reviewer, 'redteam.finding_review', { id: lane, decision: 'rejected' });
        await (draftFirst ? acceptDraft() : rejectCandidate());
        const [between] = await owner<{ review_status: string }[]>`
          select review_status from redteam_checks where id = ${mixed.checkId}`;
        expect(between?.review_status, String(draftFirst)).toBe('pending');
        await (draftFirst ? rejectCandidate() : acceptDraft());
        const [settled] = await owner<{ review_status: string }[]>`
          select review_status from redteam_checks where id = ${mixed.checkId}`;
        expect(settled?.review_status, String(draftFirst)).toBe('accepted');
      }
      // Three candidates: one accepted, one rejected, one still waiting. The check stays in
      // review, and the rejection does not replace the note of a check that has a finding.
      const three = await seed(owner);
      const trio = [
        await candidate(owner, three, 'SQL injection in GET /api/accounts (query parameter a)'),
        await candidate(owner, three, 'SQL injection in GET /api/accounts (query parameter b)'),
        await candidate(owner, three, 'SQL injection in GET /api/accounts (query parameter c)'),
      ];
      await call(app, reviewer, 'redteam.finding_review', {
        id: trio[0],
        decision: 'accepted',
        note: 'Reproduced on the staging copy.',
      });
      await call(app, reviewer, 'redteam.finding_review', { id: trio[1], decision: 'rejected' });
      const [kept] = await owner<{ review_status: string; note: string | null }[]>`
        select review_status, note from redteam_checks where id = ${three.checkId}`;
      expect(kept).toEqual({ review_status: 'pending', note: 'Reproduced on the staging copy.' });
      // Two rejections leave nothing to review and no finding.
      const none = await seed(owner);
      for (const title of ['Synthetic candidate one', 'Synthetic candidate two'])
        await call(app, reviewer, 'redteam.finding_review', {
          id: await candidate(owner, none, title),
          decision: 'rejected',
        });
      const [cleared] = await owner<{ status: string; review_status: string }[]>`
        select status, review_status from redteam_checks where id = ${none.checkId}`;
      expect(cleared?.review_status).toBe('not_required');
      expect(cleared?.status).not.toBe('finding');
    }));

  it('closes the review of a check when a rejection overtakes the accept of a draft', () =>
    withRuntimeTestDb(async (app, owner) => {
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const ids = await seed(owner);
      const lane = await candidate(owner, ids);
      const [draftRun] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, check_id, surface_id, role, state, output, review_status)
        values (${ids.workflowId}, ${ids.checkId}, ${ids.surfaceId}, 'hunt', 'done',
          ${owner.json({
            assessment: 'needs_evidence',
            summary: 'Synthetic draft',
            note: 'No finding is supported.',
            new_surfaces: [],
          })}, 'pending')
        returning id`;
      // A reviewer rejects the candidate: the check row is held, the decision is written and
      // not yet committed.
      let holding!: () => void;
      const held = new Promise<void>((resolve) => {
        holding = resolve;
      });
      let release!: () => void;
      const released = new Promise<void>((resolve) => {
        release = resolve;
      });
      const rejection = owner.begin(async (tx) => {
        await tx`select id from redteam_checks where id = ${ids.checkId} for update`;
        await tx`update redteam_findings set review_status = 'rejected' where id = ${lane}`;
        holding();
        await released;
      });
      await held;
      // The accept names the status itself, so it has no other reason to read the check.
      const accept = call(app, admin, 'redteam.agent_review', {
        id: draftRun!.id,
        decision: 'accepted',
        check_status: 'pass',
      });
      const first = await Promise.race([
        accept.then(() => 'accepted'),
        new Promise<string>((resolve) => setTimeout(() => resolve('waiting'), 400)),
      ]);
      expect(first).toBe('waiting');
      release();
      await rejection;
      await accept;
      // The accept decided after the rejection, and nothing waits any more.
      const [settled] = await owner<{ status: string; review_status: string }[]>`
        select status, review_status from redteam_checks where id = ${ids.checkId}`;
      expect(settled).toEqual({ status: 'pass', review_status: 'accepted' });
    }));

  it('counts a repeat round of an assessment as the one active run of a workflow', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await owner`update redteam_workflows set execution_mode = 'offensive', write_acknowledged = true
        where id = ${ids.workflowId}`;
      const queue = () =>
        call(app, admin, 'redteam.active_queue', {
          workflow_id: ids.workflowId,
          acknowledged: true,
        });
      // An assessment runs its active stage again. That round has a place of its own, and
      // the place of a plain active run is free.
      const [round] = await owner<{ id: string }[]>`
        insert into scan_jobs (kind, payload, dedupe_key, state, max_attempts, lease_seconds)
        values ('redteam.active', ${owner.json({ workflow_id: ids.workflowId })},
          ${`redteam:active:${ids.workflowId}:round:1`}, 'claimed', 1, 1800) returning id`;
      await expectCode(queue(), 'conflict');
      const [left] = await owner<{ count: number }[]>`
        select count(*)::int as count from scan_jobs
        where kind = 'redteam.active' and id <> ${round!.id}
          and payload ->> 'workflow_id' = ${ids.workflowId}`;
      // The refusal left nothing behind.
      expect(left?.count).toBe(0);
      // The round of another workflow does not count, and once this one has ended a run
      // is queued.
      await owner`update scan_jobs set state = 'done' where id = ${round!.id}`;
      const queued = (await queue()) as { scan_job: { deduplicated: boolean } };
      expect(queued.scan_job.deduplicated).toBe(false);
    }));

  it('lists the candidates that wait for review in pages, and nothing else', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const other = await seed(owner);
      const reader = tokenActor(randomUUID(), ['read']);
      const made: string[] = [];
      for (let index = 0; index < 5; index += 1)
        made.push(await candidate(owner, ids, `Synthetic candidate ${index}`));
      // Not listed: a decided candidate, an agent draft, and a candidate of another workflow.
      await owner`update redteam_findings set review_status = 'rejected' where id = ${made[1]!}`;
      const [run] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs (workflow_id, role) values (${ids.workflowId}, 'recon')
        returning id`;
      await owner`update redteam_findings set agent_run_id = ${run!.id} where id = ${made[3]!}`;
      await candidate(owner, other, 'Synthetic candidate elsewhere');
      const list = (input: object) =>
        call(app, reader, 'redteam.candidate_list', {
          workflow_id: ids.workflowId,
          ...input,
        }) as Promise<{
          candidates: { id: string; title: string }[];
          next_cursor: string | null;
          waiting: number;
        }>;
      const first = await list({ limit: 2 });
      expect(first.candidates.map((entry) => entry.id)).toEqual([made[0], made[2]]);
      expect(first.waiting).toBe(3);
      expect(first.next_cursor).not.toBeNull();
      const second = await list({ limit: 2, cursor: first.next_cursor });
      expect(second.candidates.map((entry) => entry.id)).toEqual([made[4]]);
      expect(second.next_cursor).toBeNull();
      // A decision takes the candidate off the list.
      await call(app, tokenActor(randomUUID(), ['read', 'triage']), 'redteam.finding_review', {
        id: made[0],
        decision: 'rejected',
      });
      const after = await list({});
      expect(after.candidates.map((entry) => entry.id)).toEqual([made[2], made[4]]);
      expect(after.waiting).toBe(2);
      await expectCode(
        call(app, reader, 'redteam.candidate_list', { workflow_id: randomUUID() }),
        'not_found'
      );
      for (const bad of [{ limit: 0 }, { limit: 201 }, { cursor: 'not-a-cursor' }])
        await expectCode(list(bad), 'invalid_input');
    }));

  it('keeps the note of a second reviewer who agrees, once', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const findingId = await candidate(owner, ids);
      const reviewer = tokenActor(randomUUID(), ['read', 'triage']);
      const review = (note?: string) =>
        call(app, reviewer, 'redteam.finding_review', {
          id: findingId,
          decision: 'accepted',
          ...(note === undefined ? {} : { note }),
        });
      await review('Reproduced on the staging copy.');
      // The same request again is a retry. A second reviewer adds a note of their own. A
      // different decision is a conflict.
      await review('Reproduced on the staging copy.');
      await review('Also reproduced with the second test account.');
      await review();
      await expectCode(
        call(app, reviewer, 'redteam.finding_review', { id: findingId, decision: 'rejected' }),
        'conflict'
      );
      const notes = await owner<{ summary: string }[]>`
        select summary from redteam_evidence
        where workflow_id = ${ids.workflowId} and kind = 'manual' order by created_at, id`;
      expect(notes.map((entry) => entry.summary).sort()).toEqual([
        'Candidate accepted in review: Also reproduced with the second test account.',
        'Candidate accepted in review: Reproduced on the staging copy.',
      ]);
    }));

  it('files an accepted candidate once and links the check to it', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const findingId = await candidate(owner, ids);
      const reviewer = tokenActor(randomUUID(), ['read', 'triage']);
      await expectCode(
        call(app, tokenActor(randomUUID(), ['read']), 'redteam.finding_review', {
          id: findingId,
          decision: 'accepted',
        }),
        'forbidden'
      );
      const accepted = (await call(app, reviewer, 'redteam.finding_review', {
        id: findingId,
        decision: 'accepted',
        note: 'Reproduced by hand.',
      })) as { finding: { review_status: string; finding_id: string | null } };
      expect(accepted.finding.review_status).toBe('accepted');
      expect(accepted.finding.finding_id).not.toBeNull();
      const again = (await call(app, reviewer, 'redteam.finding_review', {
        id: findingId,
        decision: 'accepted',
      })) as { finding: { finding_id: string | null } };
      expect(again.finding.finding_id).toBe(accepted.finding.finding_id);
      await expectCode(
        call(app, reviewer, 'redteam.finding_review', { id: findingId, decision: 'rejected' }),
        'conflict'
      );
      const global = await owner<
        { id: string; source: string; rule_id: string; severity: string; status: string }[]
      >`select id, source, rule_id, severity, status from findings`;
      expect(global).toEqual([
        {
          id: accepted.finding.finding_id,
          source: 'pentest',
          rule_id: 'redteam:sqli',
          severity: 'high',
          status: 'open',
        },
      ]);
      const [check] = await owner<
        { status: string; review_status: string; finding_id: string | null; note: string | null }[]
      >`select status, review_status, finding_id, note from redteam_checks where id = ${ids.checkId}`;
      expect(check).toEqual({
        status: 'finding',
        review_status: 'accepted',
        finding_id: accepted.finding.finding_id,
        note: 'Reproduced by hand.',
      });
      await expectCode(
        call(app, reviewer, 'redteam.finding_review', { id: randomUUID(), decision: 'accepted' }),
        'not_found'
      );
    }));

  it('rejects a candidate without filing it and releases the check only when nothing waits', () =>
    withRuntimeTestDb(async (app, owner) => {
      const ids = await seed(owner);
      const first = await candidate(owner, ids);
      const second = await candidate(owner, ids, 'SQL injection (boolean differential)');
      const reviewer: Actor = {
        kind: 'account',
        id: await insertAccount(owner, { role: 'member' }),
        scopes: ['read', 'triage', 'run'],
      };
      const status = async (): Promise<{ status: string; review_status: string }> =>
        (
          await owner<{ status: string; review_status: string }[]>`
            select status, review_status from redteam_checks where id = ${ids.checkId}`
        )[0]!;
      await call(app, reviewer, 'redteam.finding_review', { id: first, decision: 'rejected' });
      expect(await status()).toEqual({ status: 'todo', review_status: 'pending' });
      await call(app, reviewer, 'redteam.finding_review', {
        id: second,
        decision: 'rejected',
        note: 'Baseline was unstable.',
      });
      expect(await status()).toEqual({ status: 'todo', review_status: 'not_required' });
      const [filed] = await owner<{ count: number }[]>`select count(*)::int as count from findings`;
      expect(filed?.count).toBe(0);
      const rows = await owner<{ review_status: string; finding_id: string | null }[]>`
        select review_status, finding_id from redteam_findings where workflow_id = ${ids.workflowId}`;
      expect(rows).toEqual([
        { review_status: 'rejected', finding_id: null },
        { review_status: 'rejected', finding_id: null },
      ]);
    }));
});
