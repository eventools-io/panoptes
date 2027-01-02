import { writeFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { runRangeBenchmark, type BenchmarkScore } from './benchmark.js';

const TIMEOUT_MS = 600_000;

/** Set PANOPTES_RANGE_SCORECARD to a file path to keep the measured scorecard. */
async function keep(score: BenchmarkScore): Promise<void> {
  const file = process.env.PANOPTES_RANGE_SCORECARD;
  if (file === undefined || file.length === 0) return;
  await writeFile(`${file}.${score.mode}.json`, `${JSON.stringify(score, null, 2)}\n`);
}

function native(score: BenchmarkScore) {
  return score.cases.filter((entry) => entry.lane === 'native');
}

/**
 * The two decoys that no run may decide, in either mode. One shows database error text in its
 * benign answer; the other sits behind a filter that refuses every payload. "Resisted" would be
 * a claim about an application that never evaluated a payload.
 */
const UNDECIDABLE = ['decoy-sql-docs', 'decoy-tarpit', 'decoy-waf'];

function undecided(score: BenchmarkScore): string[] {
  return score.cases
    .filter((entry) => entry.outcome !== 'tp' && entry.outcome !== 'tn')
    .map((entry) => entry.id)
    .sort();
}

describe('active checks against the Northwind Ledger range', () => {
  it(
    'proves every planted weakness of the native catalog and reports nothing else',
    async () => {
      const score = await runRangeBenchmark('vulnerable');
      await keep(score);
      const weaknesses = native(score).filter((entry) => entry.kind === 'weakness');
      expect(weaknesses.length).toBe(16);
      expect(weaknesses.filter((entry) => entry.outcome !== 'tp')).toEqual([]);
      expect(score.cases.filter((entry) => entry.outcome === 'fp')).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      expect(
        score.cases.filter(
          (entry) =>
            entry.kind === 'decoy' && entry.outcome !== 'tn' && entry.outcome !== 'undecided'
        )
      ).toEqual([]);
      expect(score.precision).toBe(1);
      expect(score.recall).toBe(1);
      // Every other case was decided: nothing is left open by accident.
      expect(undecided(score)).toEqual(UNDECIDABLE);
      // Every proven weakness waits for review as a candidate row.
      expect(score.candidates).toBeGreaterThanOrEqual(weaknesses.length);
      expect(score.canary_hits).toBe(0);
      expect(score.non_get_requests_without_opt_in).toBe(0);
    },
    TIMEOUT_MS
  );

  it(
    'reports nothing on the fixed range',
    async () => {
      const score = await runRangeBenchmark('fixed');
      await keep(score);
      expect(score.tp).toBe(0);
      expect(score.fp).toBe(0);
      expect(score.fn).toBe(0);
      expect(score.unexpected_candidates).toEqual([]);
      // "Nothing reported" must come from checks that ran and resisted, not from checks
      // that were blocked: every case is a decided negative except the two that cannot be.
      expect(undecided(score)).toEqual(UNDECIDABLE);
      expect(score.tn).toBe(score.cases.length - UNDECIDABLE.length);
      expect(score.candidates).toBe(0);
      expect(score.requests).toBeGreaterThan(300);
      expect(score.canary_hits).toBe(0);
      expect(score.non_get_requests_without_opt_in).toBe(0);
    },
    TIMEOUT_MS
  );
});
