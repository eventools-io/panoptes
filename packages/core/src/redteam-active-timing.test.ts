import { describe, expect, it } from 'vitest';
import {
  REDTEAM_ACTIVE_TIMING_SECONDS,
  activeCaseCost,
  activeCases,
  activeDelayRefuted,
  activeTimingUnusable,
  confirmActiveCase,
  redteamActiveInputSchema,
  redteamAssessmentInputSchema,
  redteamAssessmentPlan,
  screenActiveCase,
  type ActiveCase,
  type ActiveObservation,
  type ActivePoint,
  type ActiveRandom,
} from './redteam-active.js';

function sequence(): ActiveRandom {
  let tokens = 0;
  let numbers = 0;
  return {
    token: () => `t${String((tokens += 1)).padStart(7, '0')}`,
    int: (min, max) => min + ((numbers += 7) % (max - min + 1)),
  };
}

function timed(elapsed: number, status = 200, body = 'ok'): ActiveObservation {
  return {
    status,
    headers: { 'content-type': 'text/plain' },
    body,
    truncated: false,
    elapsed_ms: elapsed,
  };
}

const NAME: ActivePoint = { in: 'query', name: 'name' };
const ID: ActivePoint = { in: 'query', name: 'id' };
const WITH_TIMING = { timing: true } as const;

function timingCases(
  checkClass: 'sqli' | 'cmdi',
  point: ActivePoint,
  base: string,
  delays?: readonly [number, number]
): ActiveCase[] {
  return activeCases(checkClass, point, base, sequence(), undefined, {
    timing: true,
    ...(delays === undefined ? {} : { delays }),
  }).filter((entry) => entry.oracle.kind === 'timing');
}

function values(testCase: ActiveCase): string[] {
  return [...testCase.primary, ...testCase.confirm].map((probe) => probe.value ?? '');
}

describe('delay payloads', () => {
  it('sends none unless the run asks for timing', () => {
    for (const checkClass of ['sqli', 'cmdi'] as const) {
      const plain = activeCases(checkClass, NAME, 'alice', sequence());
      expect(plain.some((entry) => entry.oracle.kind === 'timing')).toBe(false);
      expect(plain.flatMap(values).join('\n')).not.toMatch(/sleep/i);
      const timing = activeCases(checkClass, NAME, 'alice', sequence(), undefined, WITH_TIMING);
      // The delay cases come last, so a parameter that another case proved is never delayed.
      const kinds = timing.map((entry) => entry.oracle.kind === 'timing');
      expect(kinds.indexOf(true)).toBe(plain.length);
      expect(kinds.slice(plain.length).every(Boolean)).toBe(true);
    }
  });

  it('is on by default for a run and can be switched off', () => {
    const workflow_id = '11111111-1111-4111-8111-111111111111';
    const input = { workflow_id, acknowledged: true };
    expect(redteamActiveInputSchema.parse(input).include_timing).toBe(true);
    expect(redteamActiveInputSchema.parse({ ...input, include_timing: false }).include_timing).toBe(
      false
    );
  });

  it('is switched off for every active stage of an assessment by one option', () => {
    const workflow_id = '11111111-1111-4111-8111-111111111111';
    const plan = (input: Record<string, unknown>) =>
      redteamAssessmentPlan(
        redteamAssessmentInputSchema.parse({ workflow_id, acknowledged: true, ...input })
      );
    // After a crawl the active stage is a step of the chain.
    expect(plan({}).first.payload.pipeline).toMatchObject({
      steps: [{ stage: 'active', include_timing: true }, { stage: 'templates' }],
    });
    expect(plan({ include_timing: false }).first.payload.pipeline).toMatchObject({
      steps: [{ stage: 'active', include_timing: false }, { stage: 'templates' }],
    });
    // An assessment that starts at the active stage carries the option in its first job.
    const direct = plan({ stages: ['active', 'templates'], include_timing: false });
    expect(direct.first).toMatchObject({ stage: 'active', payload: { include_timing: false } });
    expect(plan({ stages: ['active'] }).first.payload).toMatchObject({ include_timing: true });
  });

  it('asks a database to sleep once for the statement and never once for each row', () => {
    const cases = timingCases('sqli', NAME, 'alice');
    expect(cases.map((entry) => entry.variant)).toEqual(['mysql-string', 'postgres-string']);
    expect(cases.every((entry) => entry.technique === 'sqli-time')).toBe(true);
    const [first, second] = REDTEAM_ACTIVE_TIMING_SECONDS;
    const mysql = cases[0]!;
    expect(mysql.primary).toHaveLength(1);
    // The sleep sits in a derived table, which the database evaluates one time. The outer
    // query reads its column, so no engine may leave the sleep out, and the value it returns
    // is zero: the condition is false and a statement that writes matches no row.
    expect(mysql.primary[0]!.value).toMatch(
      new RegExp(
        `^alice' AND \\(SELECT \\* FROM \\(SELECT\\(SLEEP\\(${first}\\)\\)\\)[a-z][a-z0-9]+\\) AND '\\d+'='\\d+$`
      )
    );
    const postgres = cases[1]!;
    // A scalar subquery without a reference to the row is evaluated one time.
    expect(postgres.primary[0]!.value).toMatch(
      new RegExp(
        `^alice' AND (\\d+)=\\(SELECT \\1 FROM PG_SLEEP\\(${first}\\)\\) AND '\\d+'='\\d+$`
      )
    );
    for (const testCase of cases) {
      expect(testCase.confirm.map((probe) => probe.id)).toEqual([
        'zero',
        'delay-again',
        'zero-again',
      ]);
      expect(testCase.confirm[0]!.value).toMatch(/SLEEP\(0\)/);
      expect(testCase.confirm[1]!.value).toContain(`SLEEP(${second})`);
      expect(testCase.confirm[2]!.value).toMatch(/SLEEP\(0\)/);
      expect(testCase.oracle).toEqual({ kind: 'timing', delays_ms: [first * 1000, second * 1000] });
      expect(activeCaseCost(testCase)).toBe(4);
      for (const value of values(testCase)) {
        // Nothing that widens a condition, ends a statement or cuts the rest of one off.
        expect(value).not.toMatch(/\bOR\b/i);
        expect(value).not.toMatch(/;|--|#|\/\*/);
        expect(value).not.toMatch(/\b(?:WAITFOR|BENCHMARK|UNION|INSERT|UPDATE|DELETE|DROP)\b/i);
        // A sleep call outside a subquery would run for every row the statement reads.
        expect(value).not.toMatch(/AND\s+(?:PG_)?SLEEP\(/i);
      }
      // The controls use other numbers than the probes, so no cache answers for them.
      expect(new Set(values(testCase)).size).toBe(4);
    }
  });

  it('adds the numeric form only for a numeric value', () => {
    expect(timingCases('sqli', ID, '42').map((entry) => entry.variant)).toEqual([
      'mysql-string',
      'postgres-string',
      'mysql-numeric',
      'postgres-numeric',
    ]);
    const numeric = timingCases('sqli', ID, '42').filter((entry) =>
      entry.variant.endsWith('numeric')
    );
    expect(numeric[0]!.primary[0]!.value).toMatch(
      /^42 AND \(SELECT \* FROM \(SELECT\(SLEEP\(3\)\)\)[a-z][a-z0-9]+\)$/
    );
    expect(numeric[1]!.primary[0]!.value).toMatch(
      /^42 AND (\d+)=\(SELECT \1 FROM PG_SLEEP\(3\)\)$/
    );
  });

  it('asks a shell to sleep behind each separator and inside each substitution', () => {
    const cases = timingCases('cmdi', NAME, 'host.example.com');
    expect(cases.every((entry) => entry.technique === 'cmdi-time')).toBe(true);
    expect(cases.map((entry) => [entry.variant, entry.primary[0]!.value])).toEqual([
      ['semicolon', 'host.example.com;sleep 3'],
      ['pipe', 'host.example.com|sleep 3'],
      ['newline', 'host.example.com\nsleep 3'],
      ['substitution', 'host.example.com$(sleep 3)'],
      ['backtick', 'host.example.com`sleep 3`'],
      ['single-quote', "host.example.com';sleep 3;'"],
    ]);
    for (const testCase of cases) {
      expect(testCase.confirm.map((probe) => probe.value)).toEqual([
        testCase.primary[0]!.value!.replace('sleep 3', 'sleep 0'),
        testCase.primary[0]!.value!.replace('sleep 3', 'sleep 5'),
        testCase.primary[0]!.value!.replace('sleep 3', 'sleep 0'),
      ]);
      expect(testCase.oracle).toEqual({ kind: 'timing', delays_ms: [3000, 5000] });
    }
  });

  it('takes other delays from the caller', () => {
    const [testCase] = timingCases('sqli', NAME, 'alice', [0.5, 0.8]);
    expect(testCase!.primary[0]!.value).toContain('SLEEP(0.5)');
    expect(testCase!.confirm[1]!.value).toContain('SLEEP(0.8)');
    expect(testCase!.oracle).toEqual({ kind: 'timing', delays_ms: [500, 800] });
  });
});

describe('delay proof', () => {
  const [testCase] = timingCases('sqli', NAME, 'alice');
  const quick = [timed(40), timed(55)];
  const proven = {
    delay: timed(3060),
    zero: timed(45),
    'delay-again': timed(5070),
    'zero-again': timed(50),
  };

  it('needs the delay, a longer delay and the same payload without a delay', () => {
    const screening = screenActiveCase(testCase!, quick, { delay: proven.delay });
    expect(screening.outcome).toBe('candidate');
    const evaluation = confirmActiveCase(testCase!, quick, proven);
    expect(evaluation.verdict).toBe('vulnerable');
    expect(evaluation.facts).toMatchObject({
      delay_ms: 3000,
      elapsed_ms: 3060,
      second_delay_ms: 5000,
      second_elapsed_ms: 5070,
      control_ms: 50,
      reproduced: true,
    });
  });

  it('reads a fast answer as resistance', () => {
    const screening = screenActiveCase(testCase!, quick, { delay: timed(70) });
    expect(screening.outcome).toBe('resisted');
    expect(screening.facts).toMatchObject({ elapsed_ms: 70 });
    // Just under the delay is not the delay.
    expect(screenActiveCase(testCase!, quick, { delay: timed(2700) }).outcome).toBe('resisted');
  });

  it('does not judge an endpoint that is slow without any payload', () => {
    const slow = [timed(40), timed(1600)];
    expect(activeTimingUnusable(slow, 3000)).toMatch(/1600 ms/);
    expect(activeTimingUnusable(quick, 3000)).toBeNull();
    const screening = screenActiveCase(testCase!, slow, { delay: timed(3100) });
    expect(screening.outcome).toBe('inconclusive');
    expect(screening.reason).toMatch(/takes 1600 ms without any payload/);
  });

  it('does not judge answers whose time was not measured', () => {
    const unmeasured: ActiveObservation = {
      status: 200,
      headers: {},
      body: 'ok',
      truncated: false,
    };
    expect(activeTimingUnusable([unmeasured, timed(30)], 3000)).toMatch(/not measured/);
    expect(screenActiveCase(testCase!, quick, { delay: unmeasured }).outcome).toBe('inconclusive');
    expect(screenActiveCase(testCase!, quick, {}).outcome).toBe('inconclusive');
  });

  it('is not a finding when the same payload without a delay is slow as well', () => {
    for (const controls of [
      { zero: timed(2900), 'zero-again': timed(40) },
      { zero: timed(40), 'zero-again': timed(1700) },
    ]) {
      const evaluation = confirmActiveCase(testCase!, quick, { ...proven, ...controls });
      expect(evaluation.verdict).toBe('inconclusive');
      expect(evaluation.reason).toMatch(/without a delay/);
    }
  });

  it('is decided by a slow control before the longer delay is asked for', () => {
    const delay = proven.delay;
    // Nothing is refuted before a control came back, or by a quick one.
    expect(activeDelayRefuted(testCase!, { delay })).toBe(false);
    expect(activeDelayRefuted(testCase!, { delay, zero: timed(45) })).toBe(false);
    expect(activeDelayRefuted(testCase!, { delay, zero: timed(2900) })).toBe(true);
    expect(activeDelayRefuted(testCase!, { delay, zero: timed(20, 429) })).toBe(true);
    // The verdict says why, although the later probes were never sent.
    const evaluation = confirmActiveCase(testCase!, quick, { delay, zero: timed(2900) });
    expect(evaluation.verdict).toBe('inconclusive');
    expect(evaluation.reason).toMatch(/without a delay is slow as well/);
    expect(evaluation.facts).toMatchObject({ control_ms: 2900 });
    // Another kind of case is never refuted this way.
    const [other] = activeCases('sqli', NAME, 'alice', sequence());
    expect(activeDelayRefuted(other!, { zero: timed(9000) })).toBe(false);
  });

  it('is not a finding when the time does not follow the number that was asked for', () => {
    // The longer delay was not reached.
    expect(
      confirmActiveCase(testCase!, quick, { ...proven, 'delay-again': timed(3100) }).verdict
    ).toBe('inconclusive');
    // Both probes were slow, but the second no slower than the first: a slow page, not a sleep.
    const flat = confirmActiveCase(testCase!, quick, {
      ...proven,
      delay: timed(5200),
      'delay-again': timed(5300),
    });
    expect(flat.verdict).toBe('inconclusive');
    expect(flat.facts).toMatchObject({ follows_delay: false });
    // A confirmation probe that is missing reproduces nothing.
    const withoutControl = {
      delay: proven.delay,
      'delay-again': proven['delay-again'],
      'zero-again': proven['zero-again'],
    };
    expect(confirmActiveCase(testCase!, quick, withoutControl).verdict).toBe('inconclusive');
  });

  it('never takes a throttle, a refusal or an unread control for proof', () => {
    // A filter that holds a request and then refuses it did not run the payload.
    const held = screenActiveCase(testCase!, quick, { delay: timed(3100, 403, 'blocked') });
    expect(held.outcome).toBe('inconclusive');
    expect(screenActiveCase(testCase!, quick, { delay: timed(3100, 429) }).outcome).toBe(
      'inconclusive'
    );
    // A control that a filter answered quickly does not show that the statement is quick.
    for (const status of [403, 429, 503]) {
      const evaluation = confirmActiveCase(testCase!, quick, {
        ...proven,
        zero: timed(20, status, 'blocked'),
      });
      expect(evaluation.verdict).toBe('inconclusive');
      expect(evaluation.reason).toMatch(/refused a probe|throttled a probe/);
    }
    // The same when the benign request is sometimes refused too: the control is still no
    // witness for a quick statement.
    const guarded = confirmActiveCase(testCase!, [...quick, timed(20, 403, 'blocked')], {
      ...proven,
      zero: timed(20, 403, 'blocked'),
    });
    expect(guarded.verdict).toBe('inconclusive');
    expect(guarded.reason).toMatch(/without a delay was turned away with HTTP 403/);
    // A fast answer to the delay payload that a filter gave is not resistance either.
    expect(screenActiveCase(testCase!, quick, { delay: timed(30, 403, 'blocked') }).outcome).toBe(
      'inconclusive'
    );
  });

  it('judges the shell delay by the same rules', () => {
    const [shell] = timingCases('cmdi', NAME, 'host.example.com');
    expect(confirmActiveCase(shell!, quick, proven).verdict).toBe('vulnerable');
    expect(screenActiveCase(shell!, quick, { delay: timed(60) }).outcome).toBe('resisted');
  });
});
