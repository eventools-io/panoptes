import { writeFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { runRangeAssessment, type AssessmentScore } from './assessment.js';

const TIMEOUT_MS = 900_000;
const STAGES = ['redteam.crawl', 'redteam.active', 'redteam.templates'];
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
      expect(score.ran).toEqual(STAGES);
      // Discovery and proof together: nothing was mapped before the request.
      const weaknesses = score.cases.filter((entry) => entry.kind === 'weakness');
      expect(weaknesses.length).toBe(13);
      expect(score.undiscovered).toEqual([]);
      expect(weaknesses.filter((entry) => entry.outcome !== 'tp')).toEqual([]);
      expect(score.cases.filter((entry) => entry.outcome === 'fp')).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      expect(score.precision).toBe(1);
      expect(score.recall).toBe(1);
      // Every proven weakness waits for review as a candidate; nothing is filed by the chain.
      expect(score.candidates).toBe(13);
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
      expect(score.ran).toEqual(STAGES);
      expect(score.tp).toBe(0);
      expect(score.fp).toBe(0);
      expect(score.candidates).toBe(0);
      expect(score.unexpected_candidates).toEqual([]);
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
      expect(score.ran).toEqual(STAGES);
      expect(score.cases.filter((entry) => entry.outcome === 'fp')).toEqual([]);
      expect(score.unexpected_candidates).toEqual([]);
      expect(score.canary_hits).toBe(0);
      // The real crawler decides what is discovered; what it finds must still be proven.
      expect(
        score.cases.filter(
          (entry) => entry.kind === 'weakness' && entry.discovered && entry.outcome !== 'tp'
        )
      ).toEqual([]);
      expect(score.tp).toBeGreaterThanOrEqual(10);
    },
    TIMEOUT_MS
  );
});
