import { writeFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { runRangeAssessment, type AssessmentScore } from './assessment.js';

const TIMEOUT_MS = 900_000;
/**
 * The chain as it must run: the crawl, then the active stage, which runs again (at most twice)
 * when it accepted surfaces of its own, then the template checks.
 */
function expectChain(ran: readonly string[]): void {
  expect(ran[0]).toBe('redteam.crawl');
  expect(ran.at(-1)).toBe('redteam.templates');
  const active = ran.slice(1, -1);
  expect(active.length).toBeGreaterThanOrEqual(1);
  expect(active.length).toBeLessThanOrEqual(3);
  expect(active.every((kind) => kind === 'redteam.active')).toBe(true);
}
const realTools =
  process.env.PANOPTES_TEST_REDTEAM_TOOLS === '1' &&
  process.env.PANOPTES_SCANNER_KATANA_BIN !== undefined &&
  process.env.PANOPTES_SCANNER_NUCLEI_BIN !== undefined &&
  process.env.PANOPTES_SCANNER_NUCLEI_TEMPLATES !== undefined;

/** Set PANOPTES_RANGE_SCORECARD to a file path to keep the measured scorecard. */
async function keep(score: AssessmentScore): Promise<void> {
  const file = process.env.PANOPTES_RANGE_SCORECARD;
  if (file === undefined || file.length === 0) return;
  await writeFile(
    `${file}.assessment-${score.crawler}.${score.mode}.json`,
    `${JSON.stringify(score, null, 2)}\n`
  );
}

describe('a whole assessment against the Northwind Ledger range', () => {
  it(
    'starts with no mapped surface, runs the chain from one request and proves every weakness',
    async () => {
      const score = await runRangeAssessment('vulnerable');
      await keep(score);
      expect(score.stages).toEqual(['crawl', 'active', 'templates']);
      expectChain(score.ran);
      // Discovery and proof together: nothing was mapped before the request.
      const weaknesses = score.cases.filter((entry) => entry.kind === 'weakness');
      expect(weaknesses.length).toBe(16);
      expect(score.undiscovered).toEqual([]);
      expect(weaknesses.filter((entry) => entry.outcome !== 'tp')).toEqual([]);
      expect(score.cases.filter((entry) => entry.outcome === 'fp')).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      expect(score.precision).toBe(1);
      expect(score.recall).toBe(1);
      expect(score.unexpected_template_candidates).toEqual([]);
      // Every proven weakness waits for review as a candidate; nothing is filed by the chain.
      expect(score.candidates).toBe(16);
      expect(score.surfaces_accepted).toBeGreaterThan(0);
      expect(score.notes.at(-1)).toBe('The assessment finished with the templates stage.');
      // The excluded area was never requested, and no DELETE was sent.
      expect(score.canary_hits).toBe(0);
    },
    TIMEOUT_MS
  );

  it(
    'reports nothing on the fixed range',
    async () => {
      const score = await runRangeAssessment('fixed');
      await keep(score);
      expectChain(score.ran);
      expect(score.tp).toBe(0);
      expect(score.fp).toBe(0);
      expect(score.candidates).toBe(0);
      expect(score.template_candidates).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      // The silence is earned: everything was discovered, tested and decided, except the two
      // decoys that no run may decide.
      expect(score.undiscovered).toEqual([]);
      expect(score.surfaces_accepted).toBeGreaterThan(0);
      expect(
        score.cases
          .filter((entry) => entry.outcome !== 'tn')
          .map((entry) => entry.id)
          .sort()
      ).toEqual(['decoy-sql-docs', 'decoy-tarpit', 'decoy-waf']);
      expect(score.requests).toBeGreaterThan(300);
      expect(score.canary_hits).toBe(0);
    },
    TIMEOUT_MS
  );

  it.skipIf(!realTools)(
    'runs the same chain with the bundled katana and nuclei binaries',
    async () => {
      const score = await runRangeAssessment('vulnerable', {
        katanaBin: process.env.PANOPTES_SCANNER_KATANA_BIN,
        nucleiBin: process.env.PANOPTES_SCANNER_NUCLEI_BIN,
        templatesRoot: process.env.PANOPTES_SCANNER_NUCLEI_TEMPLATES,
      });
      await keep(score);
      expect(score.crawler).toBe('katana');
      expectChain(score.ran);
      expect(score.cases.filter((entry) => entry.outcome === 'fp')).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      // A template candidate anywhere but at a planted, vulnerable path is a false positive.
      expect(score.unexpected_template_candidates).toEqual([]);
      expect(score.canary_hits).toBe(0);
      // The same requirement as with the stand-in crawler: every weakness that needs no
      // sign-in is discovered by the real crawler and proven.
      expect(score.undiscovered).toEqual([]);
      expect(
        score.cases.filter((entry) => entry.kind === 'weakness' && entry.outcome !== 'tp')
      ).toEqual([]);
      expect(score.tp).toBe(16);
      // The template stage ran the default profiles, fuzzing included, and the fuzzing
      // templates did match. Each match repeats a weakness that the native checks had proven
      // for the same input, so none of them is a second candidate.
      expect(score.templates?.profiles).toEqual(['exposures', 'misconfiguration', 'dast']);
      expect(score.templates?.stopped).toBeNull();
      expect(score.templates?.corroborated_matches).toBeGreaterThanOrEqual(5);
      expect(score.templates?.candidates_created).toBe(0);
      expect(score.candidates).toBe(16);
    },
    TIMEOUT_MS
  );

  it.skipIf(!realTools)(
    'reports nothing on the fixed range with the bundled binaries either',
    async () => {
      const score = await runRangeAssessment('fixed', {
        katanaBin: process.env.PANOPTES_SCANNER_KATANA_BIN,
        nucleiBin: process.env.PANOPTES_SCANNER_NUCLEI_BIN,
        templatesRoot: process.env.PANOPTES_SCANNER_NUCLEI_TEMPLATES,
      });
      await keep(score);
      expectChain(score.ran);
      expect(score.tp).toBe(0);
      expect(score.fp).toBe(0);
      expect(score.candidates).toBe(0);
      expect(score.template_candidates).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      expect(score.canary_hits).toBe(0);
      // The silence is earned here too: the real crawler discovered every case, and each was
      // tested and decided, except the two decoys that no run may decide.
      expect(score.undiscovered).toEqual([]);
      expect(score.surfaces_accepted).toBeGreaterThan(0);
      expect(
        score.cases
          .filter((entry) => entry.outcome !== 'tn')
          .map((entry) => entry.id)
          .sort()
      ).toEqual(['decoy-sql-docs', 'decoy-tarpit', 'decoy-waf']);
      // The silence of the template stage is earned as well. The fuzzing templates ran and
      // matched the decoy page that shows database error text whatever the request says. The
      // native check had found that signal in the benign answer, so the match is not stored.
      expect(score.templates?.profiles).toEqual(['exposures', 'misconfiguration', 'dast']);
      expect(score.templates?.stopped).toBeNull();
      expect(score.templates?.baseline_signal_matches).toBeGreaterThanOrEqual(1);
      expect(score.templates?.candidates_created).toBe(0);
    },
    TIMEOUT_MS
  );
});
