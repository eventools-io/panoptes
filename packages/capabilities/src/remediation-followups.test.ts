import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { assetsCapabilities } from './assets.js';
import { type Actor, exposedOverMcp } from './define.js';
import { findingsCapabilities } from './findings.js';
import { invokeWith } from './invoke.js';
import { mitigationsCapabilities, mitigationsCreate } from './mitigations.js';
import {
  followupsCreate,
  followupsList,
  followupsUpdate,
  processMitigationLifecycle,
  remediationFollowupsCapabilities,
} from './remediation-followups.js';
import { processWorkflow } from './workflow.js';
import { NOW, SYSTEM, auditRows, ctxFor, expectCode, insertAccount } from './test-support.js';

const catalog = [
  ...assetsCapabilities,
  ...findingsCapabilities,
  ...mitigationsCapabilities,
  ...remediationFollowupsCapabilities,
];

const MS_PER_HOUR = 3_600_000;
const MS_PER_DAY = 86_400_000;

function daysFromNow(days: number): Date {
  return new Date(NOW.getTime() + days * MS_PER_DAY);
}

function hoursFromNow(hours: number): Date {
  return new Date(NOW.getTime() + hours * MS_PER_HOUR);
}

async function setupFixture(db: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['triage', 'read'],
  };
  const viewer: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['read'],
  };
  const disabledAccountId = await insertAccount(db, { role: 'member', disabled: true });
  const call = (name: string, args: object = {}, actor: Actor = admin, at: Date = NOW) =>
    invokeWith(catalog, ctxFor(db, actor, at), name, args);

  await call('assets.upsert', {
    kind: 'repo',
    key: 'repo:acme/payments-service',
    name: 'acme/payments-service',
  });

  const findingA = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:acme/payments-service',
        rule_id: 'opengrep:ssrf-fetch',
        severity: 'high',
        title: 'Unvalidated SSRF target URL in webhook preview',
        location: {
          path: 'src/routes/webhooks.ts',
          route: '/api/v1/webhooks/preview',
          method: 'POST',
        },
      },
      SYSTEM
    )
  );

  const findingB = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:acme/payments-service',
        rule_id: 'opengrep:xss-innerhtml',
        severity: 'medium',
        title: 'DOM XSS in invoice note renderer',
        location: { path: 'src/views/invoice.tsx', route: '/invoices/view' },
      },
      SYSTEM
    )
  );

  return {
    admin,
    member,
    viewer,
    disabledAccountId,
    call,
    findingAId: findingA.id,
    findingBId: findingB.id,
  };
}

describe('followups.create, followups.list, and followups.update', () => {
  it('manages the full root-cause remediation lifecycle and blocks waf_only or evidence-free verification', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, viewer, disabledAccountId, call, findingAId, findingBId } =
        await setupFixture(db);

      // Viewer cannot create follow-ups.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingAId,
            title: 'Enforce outbound URL allowlist in webhook preview',
            root_cause_summary: 'User-controlled URL passed directly to fetch.',
            fix_plan: 'Validate scheme, hostname allowlist, and resolved IP ranges.',
            verification_criteria: 'Unit and integration SSRF tests pass.',
            remediation_kind: 'code_fix',
          },
          viewer
        ),
        'forbidden'
      );

      // Disabled owner rejected cleanly.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingAId,
            title: 'Enforce outbound URL allowlist',
            root_cause_summary: 'User-controlled URL passed directly to fetch.',
            fix_plan: 'Validate scheme and resolved IP ranges.',
            verification_criteria: 'SSRF tests pass.',
            remediation_kind: 'code_fix',
            owner_account_id: disabledAccountId,
          },
          member
        ),
        'invalid_input'
      );

      // Create temporary mitigation first (atomically creates paired follow-up #1 on findingA).
      const mitResult = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_ssrf_preview_temp',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 14,
            followup: {
              title: 'Enforce outbound URL allowlist and DNS IP validation',
              owner_account_id: member.id,
              due_days: 7,
              tracking_ref: 'PAY-104',
            },
          },
          member
        )
      );

      // Reject cross-finding mitigation_id on followups.create.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingBId,
            mitigation_id: mitResult.mitigation.id,
            title: 'Escape invoice notes',
            root_cause_summary: 'Raw HTML rendering of untrusted text.',
            fix_plan: 'Use plain text rendering instead of innerHTML.',
            verification_criteria: 'XSS regression test passes.',
            remediation_kind: 'code_fix',
          },
          member
        ),
        'invalid_input'
      );

      // Create standalone follow-up on findingB.
      const standalone = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingBId,
            title: 'Replace innerHTML in invoice renderer',
            root_cause_summary: 'Invoice note rendered without escaping.',
            fix_plan: 'Render invoice notes through React text nodes.',
            verification_criteria: 'Playwright XSS test passes.',
            remediation_kind: 'code_fix',
            priority: 'p2_scheduled',
            owner_account_id: admin.id,
            due_days: 5,
            tracking_ref: 'PAY-109',
          },
          admin
        )
      );
      expect(standalone.followup.status).toBe('open');
      expect(standalone.followup.mitigation_id).toBeNull();
      expect(standalone.followup.owner_name).toEqual({ text: 'Person', untrusted: true });

      // Progress follow-up #1 through in_progress -> pr_opened -> awaiting_verification.
      const inProgress = followupsUpdate.output.parse(
        await call(
          'followups.update',
          { id: mitResult.followup_id, status: 'in_progress' },
          member,
          daysFromNow(1)
        )
      );
      expect(inProgress.followup.status).toBe('in_progress');
      expect(inProgress.waf_cleanup_reminder).toBeNull();

      await call(
        'followups.update',
        {
          id: mitResult.followup_id,
          status: 'pr_opened',
          tracking_ref: 'PR #412',
        },
        member,
        daysFromNow(2)
      );

      await call(
        'followups.update',
        { id: mitResult.followup_id, status: 'awaiting_verification' },
        member,
        daysFromNow(3)
      );

      // REFUSED: verified_fixed without verification evidence on an unfixed finding.
      await expectCode(
        call(
          'followups.update',
          { id: mitResult.followup_id, status: 'verified_fixed' },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // REFUSED: verified_fixed with empty object evidence on an unfixed finding.
      await expectCode(
        call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: {},
          },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // REFUSED: verified_fixed with { waf_only: true }!
      await expectCode(
        call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: { waf_only: true, note: 'Cloudflare rule blocking' },
          },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // ACCEPTED: verified_fixed with concrete code verification evidence.
      // Because active WAF rule still exists, sets waf_cleanup_required = true and returns reminder!
      const verified = followupsUpdate.output.parse(
        await call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: {
              pr_url: 'https://github.com/acme/payments-service/pull/412',
              test_suite: 'ssrf-guard.test.ts passed',
            },
          },
          member,
          daysFromNow(4)
        )
      );
      expect(verified.followup.status).toBe('verified_fixed');
      expect(verified.followup.verified_at).toEqual(daysFromNow(4));
      expect(verified.followup.completed_at).toEqual(daysFromNow(4));
      expect(verified.followup.waf_cleanup_required).toBe(true);
      expect(verified.followup.waf_cleanup_needed).toBe(true);
      expect(verified.waf_cleanup_reminder).toContain('Retire and remove');

      // List filters: cleanup_needed_only and overdue_only at day 6 (standalone is overdue since due day 5).
      const atDay6 = followupsList.output.parse(
        await call('followups.list', {}, viewer, daysFromNow(6))
      );
      expect(atDay6.open_count).toBe(1);
      expect(atDay6.overdue_count).toBe(1);
      expect(atDay6.waf_cleanup_needed_count).toBe(1);

      const cleanupOnly = followupsList.output.parse(
        await call('followups.list', { cleanup_needed_only: true }, viewer, daysFromNow(6))
      );
      expect(cleanupOnly.items.map((i) => i.id)).toEqual([mitResult.followup_id]);

      const overdueOnly = followupsList.output.parse(
        await call('followups.list', { overdue_only: true }, viewer, daysFromNow(6))
      );
      expect(overdueOnly.items.map((i) => i.id)).toEqual([standalone.followup.id]);

      // When findingB is already fixed, verified_fixed succeeds without explicit verification_evidence,
      // yet still refuses { waf_only: true }!
      await call(
        'findings.triage',
        { id: findingBId, status: 'fixed', reason: 'React text rendering shipped' },
        admin,
        daysFromNow(6)
      );
      await expectCode(
        call(
          'followups.update',
          {
            id: standalone.followup.id,
            status: 'verified_fixed',
            verification_evidence: { waf_only: true },
          },
          admin,
          daysFromNow(6)
        ),
        'invalid_input'
      );
      const verifiedByFinding = followupsUpdate.output.parse(
        await call(
          'followups.update',
          { id: standalone.followup.id, status: 'verified_fixed' },
          admin,
          daysFromNow(6)
        )
      );
      expect(verifiedByFinding.followup.status).toBe('verified_fixed');
      expect(verifiedByFinding.waf_cleanup_reminder).toBeNull();

      // Illegal transition: cancelled -> verified_fixed is rejected as conflict.
      const cancelTarget = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingBId,
            title: 'Duplicate follow-up',
            root_cause_summary: 'Duplicate entry.',
            fix_plan: 'Cancel duplicate.',
            verification_criteria: 'None.',
            remediation_kind: 'code_fix',
          },
          admin,
          daysFromNow(6)
        )
      );
      await call(
        'followups.update',
        { id: cancelTarget.followup.id, status: 'cancelled' },
        admin,
        daysFromNow(6)
      );
      await expectCode(
        call(
          'followups.update',
          {
            id: cancelTarget.followup.id,
            status: 'verified_fixed',
            verification_evidence: { note: 'invalid jump' },
          },
          admin,
          daysFromNow(6)
        ),
        'conflict'
      );
    }));
});

describe('processMitigationLifecycle & processWorkflow sweep', () => {
  it('emits deduplicated workflow inbox notifications for expiring mitigations, overdue follow-ups, and active WAF rules on fixed findings', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, findingAId, findingBId } = await setupFixture(db);

      // 1) Finding A: active mitigation with 5d TTL + follow-up due in 3d.
      const mitA = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_ssrf_expiring',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 5,
            followup: { due_days: 3 },
          },
          admin,
          NOW
        )
      );

      // 2) Finding B: active mitigation + finding directly marked fixed (simulating scanner closure
      //    where remediation_followups.waf_cleanup_required was not updated yet).
      const mitB = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingBId,
            provider: 'nginx',
            rule_name: 'nginx_xss_cleanup',
            rule_expression: 'if ($args ~* "<script") { return 403; }',
            rule_mode: 'audit_only',
            target_scope: 'GET /invoices/view',
            ttl_days: 14,
            followup: { due_days: 10 },
          },
          admin,
          NOW
        )
      );
      await db`
        update findings
        set status = 'fixed', resolved_at = ${daysFromNow(1)}::timestamptz
        where id = ${findingBId}::uuid`;

      // Run processWorkflow at day 4:
      // - mitA expires in 24h (<= 72h -> expiring_soon)
      // - mitA follow-up was due at day 3 (overdue_remediation_followup)
      // - mitB is active on fixed findingB (waf_cleanup_needed + syncs waf_cleanup_required = true!)
      await processWorkflow(db, daysFromNow(4));

      const [rfB] = await db<{ waf_cleanup_required: boolean }[]>`
        select waf_cleanup_required from remediation_followups where id = ${mitB.followup_id}::uuid`;
      expect(rfB?.waf_cleanup_required).toBe(true);

      const noticesFirst = await db<
        {
          kind: string;
          subject: string;
          subject_id: string;
          severity: string;
        }[]
      >`
        select kind, subject, subject_id, severity
        from inbox_notices
        where kind = 'workflow'
        order by subject_id, severity`;
      expect(noticesFirst).toHaveLength(3);
      expect(noticesFirst.filter((n) => n.subject_id === findingAId)).toHaveLength(2);
      expect(noticesFirst.filter((n) => n.subject_id === findingBId)).toHaveLength(1);

      const lifecycleAuditsFirst = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(lifecycleAuditsFirst).toHaveLength(3);
      const alertKinds = lifecycleAuditsFirst
        .map((row) => (row.args as { alert_kind: string }).alert_kind)
        .sort();
      expect(alertKinds).toEqual([
        'expiring_soon',
        'overdue_remediation_followup',
        'waf_cleanup_needed',
      ]);

      // Idempotency: re-running processWorkflow (and processMitigationLifecycle directly) at day 4
      // produces ZERO duplicate notices or audit rows!
      await processWorkflow(db, daysFromNow(4));
      await db.begin((tx) => processMitigationLifecycle(tx, daysFromNow(4)));

      const noticesSecond = await db<{ id: string }[]>`
        select id from inbox_notices where kind = 'workflow'`;
      expect(noticesSecond).toHaveLength(3);

      // Advance past mitA expiry (day 5 + 2h): expired_while_unfixed fires as a distinct alert!
      await processWorkflow(db, hoursFromNow(5 * 24 + 2));
      const lifecycleAuditsAfterExpiry = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(lifecycleAuditsAfterExpiry).toHaveLength(4);
      expect(
        lifecycleAuditsAfterExpiry.some(
          (row) =>
            (row.args as { alert_kind: string; mitigation_id: string }).alert_kind ===
              'expired_while_unfixed' &&
            (row.args as { mitigation_id: string }).mitigation_id === mitA.mitigation.id
        )
      ).toBe(true);
    }));
});

describe('followups capability contract & reference hygiene', () => {
  it('enforces MCP exposure flags and satisfies scripts/reference.test.ts JSON Schema & hygiene gates', () => {
    expect(exposedOverMcp(followupsList)).toBe(true);
    expect(exposedOverMcp(followupsCreate)).toBe(false);
    expect(exposedOverMcp(followupsUpdate)).toBe(false);

    for (const cap of remediationFollowupsCapabilities) {
      const inputJson = z.toJSONSchema(cap.input, { io: 'input' });
      const outputJson = z.toJSONSchema(cap.output, {
        io: 'output',
        unrepresentable({ zodSchema }) {
          if (zodSchema instanceof z.ZodDate) return { type: 'string', format: 'date-time' };
          return 'throw';
        },
      });
      const serialized = JSON.stringify({
        name: cap.name,
        title: cap.title,
        description: cap.description,
        input_schema: inputJson,
        output_schema: outputJson,
      });
      expect(
        /"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(serialized)
      ).toBe(false);
      expect(
        /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(serialized)
      ).toBe(false);
      expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(serialized)).toBe(false);
      expect(/[^\x20-\x7e]/.test(cap.description)).toBe(false);
      expect(/[^\x20-\x7e]/.test(cap.title)).toBe(false);
    }
  });
});
