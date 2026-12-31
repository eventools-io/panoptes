import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  SEARCH_EVENT_RANGE_MAX_DAYS,
  SEARCH_RESULTS_PER_TARGET_MAX,
  buildFallbackSearchPlan,
  parseSearchResponse,
  searchModelMessages,
  searchPlanSchema,
  securitySearchFromRow,
} from './search.js';

const NOW = new Date('2026-12-10T15:00:00.000Z');

const validResponse = {
  plan: {
    targets: ['findings', 'cases'],
    findings: {
      severity: ['critical', 'high'],
      status: ['open'],
      source: 'scanner',
      overdue: true,
      repo: 'acme/hub',
      asset_key: null,
      q: 'sql',
    },
    cases: {
      status: 'open',
      severity: ['critical'],
      verdict: null,
      q: null,
    },
    assets: null,
    events: null,
    limit_per_target: 15,
  },
  explanation: 'Open overdue critical and high scanner findings and critical open cases.',
};

describe('plain-language security search contracts', () => {
  it('builds vocabulary-only system prompts and marks the user question untrusted', () => {
    const messages = searchModelMessages('Show critical findings with Bearer secretvalue1234', {
      targets: ['findings', 'cases'],
      limit: 10,
      now: NOW,
    });
    expect(messages).toHaveLength(2);
    expect(messages[0]?.role).toBe('system');
    expect(messages[1]?.role).toBe('user');
    const system = messages[0]?.content[0];
    expect(typeof system).toBe('string');
    expect(system).toContain('Allowed targets: findings, cases');
    expect(system).toContain('Never produce SQL');
    expect(system).toContain('severities: info, low, medium, high, critical');
    expect(system).not.toContain('secretvalue1234');
    expect(messages[1]?.content).toEqual([
      { untrusted: true, text: 'Show critical findings with Bearer secretvalue1234' },
    ]);
  });

  it('accepts a valid plan, clamps limit, deduplicates enums and redacts explanation text', () => {
    const parsed = parseSearchResponse(
      {
        ...validResponse,
        plan: {
          ...validResponse.plan,
          targets: ['findings', 'findings', 'cases'],
          findings: {
            ...validResponse.plan.findings,
            severity: ['critical', 'critical', 'high'],
          },
          assets: { kind: ['repo'], parent_key: null, q: 'ignored' },
          limit_per_target: 25,
        },
        explanation: 'Open findings for review. Token syntheticfixture',
      },
      { targets: ['findings', 'cases'], limit: 8, now: NOW }
    );
    expect(parsed.plan.targets).toEqual(['findings', 'cases']);
    expect(parsed.plan.findings?.severity).toEqual(['critical', 'high']);
    expect(parsed.plan.assets).toBeNull();
    expect(parsed.plan.limit_per_target).toBe(8);
    expect(parsed.explanation).toBe('Open findings for review. [redacted]');
  });

  it('refuses raw SQL fields, unknown enums, disallowed targets, bad windows and invalid text', () => {
    const tooWideStart = new Date(
      NOW.getTime() - (SEARCH_EVENT_RANGE_MAX_DAYS + 2) * 86_400_000
    ).toISOString();
    for (const bad of [
      { ...validResponse, sql: 'select * from accounts' },
      { ...validResponse, plan: { ...validResponse.plan, raw_sql: '1=1' } },
      {
        ...validResponse,
        plan: {
          ...validResponse.plan,
          findings: { ...validResponse.plan.findings, severity: ['extreme'] },
        },
      },
      {
        ...validResponse,
        plan: { ...validResponse.plan, targets: ['assets'] },
      },
      {
        ...validResponse,
        plan: { ...validResponse.plan, limit_per_target: SEARCH_RESULTS_PER_TARGET_MAX + 1 },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: ['sign_in_failed'],
            actor_kind: null,
            outcome: 'failure',
            source: null,
            since: NOW.toISOString(),
            until: NOW.toISOString(),
          },
          limit_per_target: 5,
        },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: null,
            actor_kind: null,
            outcome: null,
            source: null,
            since: tooWideStart,
            until: NOW.toISOString(),
          },
          limit_per_target: 5,
        },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: null,
            actor_kind: null,
            outcome: null,
            source: null,
            since: tooWideStart,
            until: null,
          },
          limit_per_target: 5,
        },
      },
      { ...validResponse, explanation: 'Bearer syntheticfixture' },
      { ...validResponse, explanation: 'bad' + String.fromCharCode(0) },
      { ...validResponse, explanation: String.fromCharCode(0xd800) },
    ])
      expect(() =>
        parseSearchResponse(bad, { targets: ['findings', 'cases', 'events'], limit: 10, now: NOW })
      ).toThrow(/^Invalid search plan$/);
  });

  it('builds a deterministic schema-valid keyword fallback without contacting a model', () => {
    const result = buildFallbackSearchPlan(
      'Show overdue critical scanner findings about checkout',
      { targets: null, limit: 12, now: NOW, reason: 'switched_off' }
    );
    expect(searchPlanSchema.parse(result.plan)).toEqual(result.plan);
    expect(result.plan.targets).toEqual(['findings']);
    expect(result.plan.findings).toMatchObject({
      severity: ['critical'],
      source: 'scanner',
      overdue: true,
      q: 'checkout',
    });
    expect(result.plan.limit_per_target).toBe(12);
    expect(result.explanation).toContain('switched off');
    expect(result.explanation).toContain('no model answer applied');

    const eventsFallback = buildFallbackSearchPlan('failed sign_in_failed events in last 7 days', {
      targets: null,
      limit: 5,
      now: NOW,
      reason: 'budget_exceeded',
    });
    expect(eventsFallback.plan.targets).toEqual(['events']);
    expect(eventsFallback.plan.events).toMatchObject({
      action: ['sign_in_failed'],
      outcome: 'failure',
      since: new Date(NOW.getTime() - 7 * 86_400_000).toISOString(),
    });
  });

  it('drops question words from the fallback keywords and names the ones it requires', () => {
    const ask = (question: string) =>
      buildFallbackSearchPlan(question, {
        targets: null,
        limit: 10,
        now: NOW,
        reason: 'switched_off',
      });
    for (const question of [
      'Do we have any critical findings?',
      'How many critical findings do we have?',
      'What critical findings are open right now?',
      'Can you please list critical findings',
      'Critical findings in the last 30 days',
    ]) {
      const { plan, explanation } = ask(question);
      expect(plan.targets, question).toEqual(['findings']);
      expect(plan.findings, question).toMatchObject({ severity: ['critical'], q: null });
      expect(explanation, question).not.toContain('Keywords required');
    }

    const keywords = ask('How many critical sql findings are in the checkout report?');
    expect(keywords.plan.findings?.q).toBe('sql checkout report');
    expect(keywords.explanation).toContain('Keywords required in findings: sql, checkout, report.');
    // A negation changes the question, so it is never dropped as filler.
    expect(ask('findings that do not mention checkout').plan.findings?.q).toContain('not');
    // Parts of the question that only filter other records are named instead of passing silently.
    expect(ask('Which repos have critical findings?')).toMatchObject({
      plan: { findings: { severity: ['critical'], q: null }, assets: { kind: ['repo'], q: null } },
      explanation: expect.stringContaining('The asset kind applies to assets only.') as string,
    });
    expect(ask('Critical findings in the last 30 days').explanation).toContain(
      'The time range applies to events only.'
    );
    // Event searches have no keyword filter, so no keyword is claimed for them.
    const events = ask('failed sign_in_failed events for mallory');
    expect(events.plan.targets).toEqual(['events']);
    expect(events.explanation).not.toContain('Keywords required');
  });

  it('reads asset kinds and finding statuses written as words, plurals or identifiers', () => {
    const ask = (question: string) =>
      buildFallbackSearchPlan(question, {
        targets: null,
        limit: 10,
        now: NOW,
        reason: 'switched_off',
      }).plan;
    for (const [question, kind] of [
      ['Domain and edge function assets', ['edge_function', 'domain']],
      ['edge_function assets', ['edge_function']],
      ['List our domains, sites and branches.', ['branch', 'site', 'domain']],
      // The longer name wins: a cloud account is not also an account.
      ['Show cloud accounts', ['cloud_account']],
      ['Show accounts and cloud accounts', ['account', 'cloud_account']],
    ] as const)
      expect(ask(question).assets, question).toMatchObject({ kind, q: null });

    for (const [question, status] of [
      ['accepted risk findings', ['accepted_risk']],
      ['Do we have any false-positive or fixed findings?', ['false_positive', 'fixed']],
      ['findings awaiting promotion', ['awaiting_promotion']],
    ] as const)
      expect(ask(question).findings, question).toMatchObject({ status, q: null });

    // A kind inside a longer name stays part of that name.
    expect(ask('findings in acme/edge-function-gateway')).toMatchObject({
      targets: ['findings'],
      findings: { q: 'acme edge function gateway' },
    });
  });

  it('keeps event actions literal so failed sign-ins are not narrowed to successful ones', () => {
    const { plan } = buildFallbackSearchPlan('Failed sign-in events', {
      targets: null,
      limit: 10,
      now: NOW,
      reason: 'switched_off',
    });
    expect(plan.targets).toEqual(['events']);
    expect(plan.events).toMatchObject({ action: null, outcome: 'failure' });
  });

  it('marks stored security_searches question, plan and explanation as untrusted', () => {
    const row = securitySearchFromRow({
      id: randomUUID(),
      account_id: randomUUID(),
      question: 'open critical findings',
      requested_targets: ['findings'],
      requested_limit: 10,
      state: 'done',
      mode: 'fallback',
      fallback_reason: 'switched_off',
      plan: validResponse.plan,
      explanation: 'Fallback search',
      model_call_id: null,
      attempts: 1,
      created_at: NOW,
      started_at: NOW,
      finished_at: NOW,
    });
    expect(row.question).toEqual({ untrusted: true, text: 'open critical findings' });
    expect(row.explanation).toEqual({ untrusted: true, text: 'Fallback search' });
    expect(row.plan).toEqual({ untrusted: true, text: JSON.stringify(validResponse.plan) });
  });
});
