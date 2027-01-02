import { describe, expect, it } from 'vitest';
import {
  REDTEAM_ACTIVE_CLASSES,
  activeCaseCost,
  activeCases,
  activeFinding,
  activeReferenceUnusable,
  confirmActiveCase,
  screenActiveCase,
  type ActiveCase,
  type ActiveObservation,
  type ActivePoint,
  type ActiveRandom,
} from './redteam-active.js';
import { redteamFindingInputSchema } from './redteam.js';

function sequence(): ActiveRandom {
  let tokens = 0;
  let numbers = 0;
  return {
    token: () => `t${String((tokens += 1)).padStart(7, '0')}`,
    int: (min, max) => min + ((numbers += 7) % (max - min + 1)),
  };
}

function page(body: string, status = 200): ActiveObservation {
  return {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body,
    truncated: false,
  };
}

const ORIGIN = 'https://app.example.test';
const URL_POINT: ActivePoint = { in: 'query', name: 'url' };

const START = [
  '<html><head><title>Northwind Ledger</title></head><body>',
  '<h1>Northwind Ledger operations console</h1>',
  '<p>Accounts, invoices and the quarter close checklist.</p>',
  '<a href="/search?q=ledger">Search</a>',
  '</body></html>',
].join('\n');
const PREVIEW = '<html><body><h1>Link preview</h1><pre>No link yet.</pre></body></html>';
const framed = (inner: string): string =>
  `<html><body><h1>Link preview</h1><pre>\n${inner}\n</pre></body></html>`;
const NOT_FOUND = '<html><body><h1>Not found</h1></body></html>';

function ssrfCase(): ActiveCase {
  const [testCase] = activeCases('ssrf', URL_POINT, 'https://docs.example.com/', sequence(), '', {
    origin: ORIGIN,
  });
  return testCase!;
}

const baselines = [page(PREVIEW), page(PREVIEW)];
const reference = { reference: page(START), 'reference-again': page(START) };
const proven = {
  ...reference,
  first: page(framed(START)),
  control: page(framed(NOT_FOUND)),
  second: page(framed(START)),
};

describe('server-side request cases', () => {
  it('is a class of the catalog and asks only for pages of the target itself', () => {
    expect(REDTEAM_ACTIVE_CLASSES).toContain('ssrf');
    const cases = activeCases('ssrf', URL_POINT, 'https://docs.example.com/', sequence(), '', {
      origin: ORIGIN,
    });
    expect(cases).toHaveLength(1);
    const [testCase] = cases;
    expect(testCase).toMatchObject({
      check_class: 'ssrf',
      technique: 'ssrf-response',
      variant: 'own-origin',
      oracle: { kind: 'fetched-page' },
    });
    expect(testCase!.primary).toEqual([{ id: 'first', value: `${ORIGIN}/` }]);
    expect(testCase!.confirm.map((probe) => probe.id)).toEqual(['control', 'second']);
    // The control is a path that cannot exist, and the second probe is the start page with a
    // query that no cache has seen.
    expect(testCase!.confirm[0]!.value).toMatch(
      /^https:\/\/app\.example\.test\/\.panoptes-control-[a-z0-9]{16}$/
    );
    expect(testCase!.confirm[1]!.value).toMatch(/^https:\/\/app\.example\.test\/\?[a-z0-9]{8}$/);
    expect(activeCaseCost(testCase!)).toBe(3);
    for (const probe of [...testCase!.primary, ...testCase!.confirm])
      expect(new URL(probe.value!).origin).toBe(ORIGIN);
  });

  it('builds no case without the origin of the surface', () => {
    expect(activeCases('ssrf', URL_POINT, 'x', sequence())).toEqual([]);
    expect(activeCases('ssrf', null, '', sequence(), '', { origin: ORIGIN })).toEqual([]);
  });
});

describe('server-side request proof', () => {
  it('needs the text of the start page twice and a path that cannot exist without it', () => {
    const testCase = ssrfCase();
    const screening = screenActiveCase(testCase, baselines, {
      ...reference,
      first: proven.first,
    });
    expect(screening.outcome).toBe('candidate');
    const evaluation = confirmActiveCase(testCase, baselines, proven);
    expect(evaluation.verdict).toBe('vulnerable');
    expect(evaluation.facts).toMatchObject({ reproduced: true, control_shows_page: false });
    expect(Number(evaluation.facts.lines_matched)).toBeGreaterThanOrEqual(2);
    const finding = activeFinding(testCase, evaluation, {
      method: 'GET',
      location: '/tools/preview',
      authenticated: false,
    });
    expect(redteamFindingInputSchema.safeParse(finding).success).toBe(true);
    expect(finding.title).toBe(
      'Server-side request forgery in GET /tools/preview (query parameter url)'
    );
    // The start page itself is not written into the finding.
    expect(JSON.stringify(finding)).not.toContain('quarter close checklist');
    // The impact says what was shown and what was not: a fetch of the application's own
    // page, and no reach to anything else.
    expect(finding.impact).toMatch(/fetched an address of its own origin/);
    expect(finding.impact).toMatch(/was not tested/);
    expect(finding.impact).not.toMatch(/An attacker could make the server read internal/);
  });

  it('reads a value that is only shown back as resistance', () => {
    const testCase = ssrfCase();
    const echoed = page(framed(`You asked for ${ORIGIN}/`));
    const screening = screenActiveCase(testCase, baselines, { ...reference, first: echoed });
    expect(screening.outcome).toBe('resisted');
  });

  it('recognizes a copy that the application shows encoded', () => {
    const testCase = ssrfCase();
    const escaped = (text: string): string =>
      text
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;');
    const quoted = (text: string): string => `{"preview":${JSON.stringify(text)}}`;
    for (const encode of [escaped, quoted]) {
      const evaluation = confirmActiveCase(testCase, baselines, {
        ...reference,
        first: page(framed(encode(START))),
        control: page(framed(encode(NOT_FOUND))),
        second: page(framed(encode(START))),
      });
      expect(evaluation.verdict).toBe('vulnerable');
      // A control that shows the start page encoded is still a page that always shows it.
      const always = confirmActiveCase(testCase, baselines, {
        ...reference,
        first: page(framed(encode(START))),
        control: page(framed(encode(START))),
        second: page(framed(encode(START))),
      });
      expect(always.verdict).toBe('inconclusive');
      expect(always.facts).toMatchObject({ control_shows_page: true });
    }
  });

  it('leaves a case open when the answer shows only part of the start page', () => {
    const testCase = ssrfCase();
    // One of the three pieces came back: not a copy, and not nothing either.
    const partial = page(framed('<h1>Northwind Ledger operations console</h1>'));
    const screening = screenActiveCase(testCase, baselines, { ...reference, first: partial });
    expect(screening.outcome).toBe('inconclusive');
    expect(screening.reason).toMatch(/shows part of the text of the start page/);
    expect(screening.facts).toMatchObject({ lines_matched: 1 });
  });

  it('leaves a case open when the probe alone makes the application fail', () => {
    const testCase = ssrfCase();
    // The benign address is answered; the address of the target itself ends in a server error.
    const failed = screenActiveCase(testCase, baselines, {
      ...reference,
      first: page('Bad gateway', 502),
    });
    expect(failed.outcome).toBe('inconclusive');
    expect(failed.reason).toMatch(/server error/);
    // An application that rejects the value has evaluated it.
    const rejected = screenActiveCase(testCase, baselines, {
      ...reference,
      first: page('This host is not on the preview list.', 400),
    });
    expect(rejected.outcome).toBe('resisted');
  });

  it('tries a bounded number of pieces of a large start page, longest first', () => {
    // Every long line of this start page is on the tested page as well. The lines that would
    // tell the two apart are shorter, and there are more long ones than the check tries.
    const shared = Array.from(
      { length: 260 },
      (_value, index) =>
        `<p>Shared layout line number ${String(index).padStart(3, '0')} of the ledger shell</p>`
    );
    const own = ['<p>Only on the start page, one</p>', '<p>Only on the start page, two</p>'];
    const start = [...shared, ...own].join('\n');
    const shell = [page(shared.join('\n')), page(shared.join('\n'))];
    const readings = { reference: page(start), 'reference-again': page(start) };
    expect(activeReferenceUnusable(readings, shell)).toMatch(
      /no text that the tested page does not show/
    );
    // With fewer shared lines the same two lines are found.
    const small = [page(shared.slice(0, 50).join('\n')), page(shared.slice(0, 50).join('\n'))];
    const smaller = [...shared.slice(0, 50), ...own].join('\n');
    expect(
      activeReferenceUnusable({ reference: page(smaller), 'reference-again': page(smaller) }, small)
    ).toBeNull();
  });

  it('does not judge a page that shows the text of the start page anyway', () => {
    const testCase = ssrfCase();
    const portal = [page(framed(START)), page(framed(START))];
    const screening = screenActiveCase(testCase, portal, {
      ...reference,
      first: page(framed(START)),
    });
    expect(screening.outcome).toBe('inconclusive');
    expect(screening.reason).toMatch(/no text that the tested page does not show/);
  });

  it('uses only text that the start page shows every time', () => {
    const testCase = ssrfCase();
    const stamped = (nonce: string): string =>
      START.replace(
        '</body>',
        `<p>Request id ${nonce}, generated for this visit only.</p>\n</body>`
      );
    // The copy that the target fetched has a nonce of its own. The lines without one prove it.
    const evaluation = confirmActiveCase(testCase, baselines, {
      reference: page(stamped('a1b2c3d4e5f6a7b8')),
      'reference-again': page(stamped('0f9e8d7c6b5a4f3e')),
      first: page(framed(stamped('1111222233334444'))),
      control: page(framed(NOT_FOUND)),
      second: page(framed(stamped('5555666677778888'))),
    });
    expect(evaluation.verdict).toBe('vulnerable');
    // A start page of which no line stays the same cannot be recognized.
    const changing = screenActiveCase(testCase, baselines, {
      reference: page('<p>Visit 1111222233334444 at this moment only.</p>'),
      'reference-again': page('<p>Visit 5555666677778888 at this moment only.</p>'),
      first: page(framed('<p>Visit 9999000011112222 at this moment only.</p>')),
    });
    expect(changing.outcome).toBe('inconclusive');
  });

  it('is not a finding when a path that cannot exist shows the start page too', () => {
    const testCase = ssrfCase();
    const evaluation = confirmActiveCase(testCase, baselines, {
      ...proven,
      control: page(framed(START)),
    });
    expect(evaluation.verdict).toBe('inconclusive');
    expect(evaluation.reason).toMatch(/path that cannot exist/);
    expect(evaluation.facts).toMatchObject({ control_shows_page: true });
  });

  it('is not a finding when the text does not come back a second time', () => {
    const testCase = ssrfCase();
    expect(
      confirmActiveCase(testCase, baselines, { ...proven, second: page(framed(NOT_FOUND)) }).verdict
    ).toBe('inconclusive');
    const { second: _second, ...withoutSecond } = proven;
    void _second;
    expect(confirmActiveCase(testCase, baselines, withoutSecond).verdict).toBe('inconclusive');
  });

  it('never takes an unread start page or an unread control for proof', () => {
    const testCase = ssrfCase();
    for (const unread of [
      // The text would be recognized; it is the status that makes the reading unusable.
      { reference: page(START, 404), 'reference-again': page(START, 404) },
      { reference: page(START, 302), 'reference-again': page(START, 302) },
      { reference: { ...page(START), truncated: true }, 'reference-again': page(START) },
      { reference: page(START) },
      { reference: page('short'), 'reference-again': page('short') },
    ]) {
      const screening = screenActiveCase(testCase, baselines, { ...unread, first: proven.first });
      expect(screening.outcome).toBe('inconclusive');
      // A caller learns the same before it sends the probe, and with the same words.
      expect(activeReferenceUnusable(unread, baselines)).toBe(screening.reason);
    }
    expect(activeReferenceUnusable(reference, baselines)).toBeNull();
    for (const control of [
      page('blocked', 403),
      page('slow down', 429),
      { ...page(framed(NOT_FOUND)), truncated: true },
    ]) {
      const evaluation = confirmActiveCase(testCase, baselines, { ...proven, control });
      expect(evaluation.verdict).toBe('inconclusive');
    }
    // A filter that refused the probe did not fetch anything.
    const refused = screenActiveCase(testCase, baselines, {
      ...reference,
      first: page('blocked', 403),
    });
    expect(refused.outcome).toBe('inconclusive');
  });
});
