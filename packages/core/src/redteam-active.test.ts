import { describe, expect, it } from 'vitest';
import {
  ACTIVE_EXPOSED_FILES,
  REDTEAM_ACTIVE_CLASSES,
  REDTEAM_ACTIVE_LIMITS,
  activeCheckRisk,
  activeCoverageClasses,
  activeExposedFileCase,
  exposedFileAt,
  exposedFileMatches,
  REDTEAM_TEMPLATE_CLASS_TAGS,
  REDTEAM_TEMPLATE_PROFILES,
  REDTEAM_TEMPLATE_PROFILE_CLASSES,
  redteamCrawlInputSchema,
  isMethodOverrideName,
  namesMethodOverride,
  redteamForbiddenTemplateProfiles,
  redteamForbiddenTemplateTags,
  redteamUnenforceableTemplateClasses,
  redteamTemplatesInputSchema,
  activeBaseValue,
  activeCaseCost,
  activeCases,
  activeDiscoveredRoute,
  activeDiscoveredSurface,
  activeDiscoveredSurfaces,
  activeExampleValue,
  activeFinding,
  activeFingerprint,
  activePoints,
  buildActiveRequest,
  confirmActiveCase,
  discoverActiveLinks,
  matchActiveLocation,
  planActiveChecks,
  redteamActiveInputSchema,
  redteamActiveJobSchema,
  redteamAssessmentInputSchema,
  redteamAssessmentPlan,
  redteamCrawlJobSchema,
  screenActiveCase,
  sqlErrorEngine,
  type ActiveCase,
  type ActiveCheck,
  type ActiveObservation,
  type ActiveObservations,
  type ActiveRandom,
  type ActiveSurface,
} from './redteam-active.js';
import {
  REDTEAM_CHECK_CLASSES,
  redteamFindingInputSchema,
  redteamSurfaceInputSchema,
} from './redteam.js';

const WORKFLOW = '11111111-1111-4111-8111-111111111111';
const SURFACE = '22222222-2222-4222-8222-222222222222';
const CHECK = '33333333-3333-4333-8333-333333333333';

function sequence(): ActiveRandom {
  let tokens = 0;
  let numbers = 0;
  return {
    token: () => `t${String((tokens += 1)).padStart(7, '0')}`,
    int: (min, max) => min + ((numbers += 7) % (max - min + 1)),
  };
}

function observed(
  body: string,
  status = 200,
  headers: Record<string, string> = { 'content-type': 'text/html; charset=utf-8' }
): ActiveObservation {
  return { status, headers, body, truncated: false };
}

function surface(overrides: Partial<ActiveSurface> = {}): ActiveSurface {
  return {
    id: SURFACE,
    kind: 'route',
    location: '/api/accounts',
    method: 'GET',
    params: [{ name: 'name', in: 'query', tags: ['string'] }],
    review_status: 'not_required',
    ...overrides,
  };
}

function check(overrides: Partial<ActiveCheck> = {}): ActiveCheck {
  return {
    id: CHECK,
    surface_id: SURFACE,
    check_class: 'sqli',
    status: 'todo',
    review_status: 'not_required',
    risk_score: 62,
    ...overrides,
  };
}

function only(cases: ActiveCase[], technique: string, variant: string): ActiveCase {
  const found = cases.find((entry) => entry.technique === technique && entry.variant === variant);
  if (found === undefined) throw new Error(`no ${technique} ${variant} case`);
  return found;
}

const POINT = { name: 'name', in: 'query' } as const;

describe('active check input', () => {
  it('requires acknowledgement and applies bounded defaults', () => {
    const parsed = redteamActiveInputSchema.parse({ workflow_id: WORKFLOW, acknowledged: true });
    expect(parsed).toMatchObject({
      include_mutating: false,
      recheck: false,
      discover: true,
      max_requests: REDTEAM_ACTIVE_LIMITS.defaultRequests,
    });
    expect(
      redteamActiveInputSchema.safeParse({ workflow_id: WORKFLOW, acknowledged: false }).success
    ).toBe(false);
    expect(redteamActiveInputSchema.safeParse({ workflow_id: WORKFLOW }).success).toBe(false);
  });

  it('refuses out-of-range budgets, duplicates and unknown fields', () => {
    const base = { workflow_id: WORKFLOW, acknowledged: true };
    for (const bad of [
      { max_requests: 9 },
      { max_requests: 2001 },
      { surface_ids: [] },
      { surface_ids: [SURFACE, SURFACE] },
      { check_classes: ['sqli', 'sqli'] },
      { check_classes: ['authn'] },
      { payload: "' OR 1=1" },
    ])
      expect(redteamActiveInputSchema.safeParse({ ...base, ...bad }).success).toBe(false);
  });

  it('settles only classes that the ledger already knows', () => {
    const ledger = new Set<string>(REDTEAM_CHECK_CLASSES);
    for (const name of REDTEAM_ACTIVE_CLASSES) expect(ledger.has(name)).toBe(true);
  });
});

describe('active check planning', () => {
  it('orders eligible checks by risk and explains every skipped one', () => {
    const second = '44444444-4444-4444-8444-444444444444';
    const plan = planActiveChecks({
      surfaces: [surface(), surface({ id: second, method: 'POST', location: '/api/feedback' })],
      checks: [
        check({ id: 'a', risk_score: 40, check_class: 'xss' }),
        check({ id: 'b', risk_score: 70 }),
        check({ id: 'c', surface_id: second }),
        check({ id: 'd', check_class: 'authn' }),
        check({ id: 'e', status: 'pass', check_class: 'ssti' }),
        check({ id: 'f', review_status: 'pending', check_class: 'cmdi' }),
      ],
      includeMutating: false,
      recheck: false,
      forbiddenClasses: [],
      forbiddenMethods: [],
    });
    expect(plan.tasks.map((task) => task.check_id)).toEqual(['b', 'a']);
    expect(plan.skipped.map((entry) => [entry.check_id, entry.reason])).toEqual([
      ['f', 'A review of this check is pending.'],
      ['c', 'A write-method surface needs the include_mutating option.'],
    ]);
  });

  it('never plans DELETE, HEAD, forbidden, rejected or parameterless work', () => {
    const ids = ['s1', 's2', 's3', 's4', 's5'];
    const plan = planActiveChecks({
      surfaces: [
        surface({ id: ids[0]!, method: 'DELETE' }),
        surface({ id: ids[1]!, method: 'HEAD' }),
        surface({ id: ids[2]!, method: 'PUT' }),
        surface({ id: ids[3]!, review_status: 'rejected' }),
        surface({ id: ids[4]!, params: [{ name: 'x-trace', in: 'header', tags: [] }] }),
      ],
      checks: ids.map((id) => check({ id: `c-${id}`, surface_id: id })),
      includeMutating: true,
      recheck: false,
      forbiddenClasses: [],
      forbiddenMethods: ['put'],
    });
    expect(plan.tasks).toEqual([]);
    expect(plan.skipped.map((entry) => entry.reason)).toEqual([
      'DELETE surfaces are never tested automatically.',
      'A HEAD surface returns no body to evaluate.',
      'Excluded by the engagement rules.',
      'The surface is pending review or rejected.',
      'The surface declares no path, query, JSON or form parameter to test.',
    ]);
  });

  it('tests write methods and settled checks only on request', () => {
    const post = surface({
      method: 'POST',
      params: [{ name: 'message', in: 'json', tags: [] }],
    });
    const options = {
      surfaces: [post],
      checks: [check({ status: 'finding' })],
      forbiddenClasses: [],
      forbiddenMethods: [],
    };
    expect(planActiveChecks({ ...options, includeMutating: true, recheck: false }).tasks).toEqual(
      []
    );
    expect(
      planActiveChecks({ ...options, includeMutating: true, recheck: true }).tasks
    ).toHaveLength(1);
    expect(
      planActiveChecks({
        ...options,
        includeMutating: true,
        recheck: false,
        surfaceIds: [SURFACE],
      }).skipped[0]?.reason
    ).toBe('The check is finding; select recheck to test it again.');
  });

  it('plans a surface-level exposure check without parameters', () => {
    const plan = planActiveChecks({
      surfaces: [surface({ kind: 'service', params: [], location: 'https://example.test/' })],
      checks: [check({ check_class: 'exposure' }), check({ id: 'x', check_class: 'sqli' })],
      includeMutating: false,
      recheck: false,
      forbiddenClasses: [],
      forbiddenMethods: [],
    });
    expect(plan.tasks.map((task) => [task.check_class, task.points])).toEqual([['exposure', []]]);
    expect(plan.skipped[0]?.reason).toBe('Active checks test HTTP route surfaces.');
  });

  it('tries the most relevant parameters first and caps them', () => {
    const params = ['a', 'b', 'c', 'd', 'e', 'next', 'g', 'redirect_url'].map((name) => ({
      name,
      in: 'query' as const,
      tags: [],
    }));
    const plan = planActiveChecks({
      surfaces: [surface({ params })],
      checks: [check({ check_class: 'open-redirect' })],
      includeMutating: false,
      recheck: false,
      forbiddenClasses: [],
      forbiddenMethods: [],
    });
    const names = plan.tasks[0]?.points.map((point) => point.name);
    expect(names?.slice(0, 2)).toEqual(['next', 'redirect_url']);
    expect(names).toHaveLength(REDTEAM_ACTIVE_LIMITS.maxPointsPerCheck);
  });
});

describe('active request building', () => {
  it('derives benign base values from examples, types and names', () => {
    expect(activeBaseValue({ name: 'status', tags: ['string', 'example:open'] })).toBe('open');
    expect(activeBaseValue({ name: 'status', tags: ['example=a=b'] })).toBe('a=b');
    expect(activeBaseValue({ name: 'total', tags: ['Integer'] })).toBe('1');
    expect(activeBaseValue({ name: 'invoice_id', tags: [] })).toBe('1');
    expect(activeBaseValue({ name: 'active', tags: ['boolean'] })).toBe('true');
    expect(activeBaseValue({ name: 'q', tags: [] })).toBe('panoptes');
  });

  it('encodes every value so a payload cannot add a parameter or a path segment', () => {
    const target = surface({
      location: '/files/{name}?ignored=1#fragment',
      params: [
        { name: 'name', in: 'path', tags: [] },
        { name: 'q', in: 'query', tags: [] },
        { name: 'x-trace', in: 'header', tags: [] },
      ],
    });
    const bases = new Map([
      ['path:name', 'welcome.txt'],
      ['query:q', 'a b'],
    ]);
    expect(buildActiveRequest(target, bases)).toEqual({
      method: 'GET',
      location: '/files/welcome.txt?q=a%20b',
    });
    const injected = buildActiveRequest(target, bases, {
      point: { name: 'name', in: 'path' },
      value: '../../etc/passwd?x=1&y=2#z',
    });
    expect(injected.location).toBe('/files/..%2F..%2Fetc%2Fpasswd%3Fx%3D1%26y%3D2%23z?q=a%20b');
    const query = buildActiveRequest(target, bases, {
      point: { name: 'q', in: 'query' },
      value: "x' AND '1'='1&admin=1",
    });
    expect(query.location).toBe("/files/welcome.txt?q=x'%20AND%20'1'%3D'1%26admin%3D1");
  });

  it('never sends a parameter that a framework reads as the request method', () => {
    for (const name of ['_method', '_METHOD', ' _method ', 'X-HTTP-Method-Override', '_httpMethod'])
      expect(isMethodOverrideName(name), name).toBe(true);
    // What a target's parser may read as that name: PHP turns ".", " ", "+" and "[" into "_".
    for (const name of ['.method', ' .method', '[method', '+method', '__method', 'X-HTTP-Method'])
      expect(isMethodOverrideName(name), name).toBe(true);
    for (const name of ['method', 'payment_method', '_methods', 'payment.method', 'a[method]'])
      expect(isMethodOverrideName(name), name).toBe(false);
    const target = surface({
      method: 'POST',
      params: [
        { name: '_method', in: 'form', tags: ['example:DELETE'] },
        { name: '_method', in: 'query', tags: ['example:DELETE'] },
        { name: 'note', in: 'form', tags: [] },
      ],
    });
    expect(activePoints(target)).toEqual([{ name: 'note', in: 'form' }]);
    const request = buildActiveRequest(target, new Map([['form:note', 'hello']]));
    expect(request.location).toBe('/api/accounts');
    expect(request.body).toBe('note=hello');
    const found = discoverActiveLinks(
      '<a href="/x?_method=DELETE&id=1">x</a><form method="post" action="/y"><input name="_method" value="DELETE"><input name="title"></form>',
      'http://127.0.0.1:4000/'
    );
    expect(found.map((entry) => entry.params.map((param) => param.name))).toEqual([
      ['id'],
      ['title'],
    ]);
  });

  it('recognises a method override name in any encoding and no ordinary parameter', () => {
    for (const text of [
      '?_method=DELETE',
      'a=1&_method=put',
      '%5Fmethod=DELETE',
      '%255Fmethod=DELETE',
      '%25255fMETHOD=x',
      '{"_method":"DELETE"}',
      '{"\\u005fmethod":"x"}',
      'name="_method"',
      'name=_method',
      'user[_method]=delete',
      '_\0m\0e\0t\0h\0o\0d\0=x',
      '_me%00thod=x',
      'X-HTTP-Method-Override=DELETE',
      'x_http_method_override=DELETE',
      '_httpMethod=DELETE',
      '_method',
    ])
      expect(namesMethodOverride(text), text).toBe(true);
    for (const text of [
      // Names that become "_method" in the target's parser, and the header-style names.
      '.method=DELETE',
      'a=1&%2Emethod=DELETE',
      'a=1&+method=DELETE',
      'a=1&%5Bmethod=DELETE',
      'Content-Disposition: form-data; name=".method"\r\n\r\nDELETE',
      'x-http-method=DELETE',
      'X-Method-Override=PUT',
      'httpMethod=DELETE',
      // Encodings of the underscore that a lenient decoder undoes.
      '%c1%9fmethod=DELETE',
      '\u00c1\u009fmethod=DELETE',
      '\uff3fmethod=DELETE',
      '%u005fmethod=DELETE',
      '&#95;method=DELETE',
      '&#x5f;method=DELETE',
      '{"\\x5fmethod":"DELETE"}',
      'name="=5Fmethod"',
      '_\0m\0e\0t\0h\0o\0d\0=\0D',
      // A decoding step must not hide what the plain reading shows: a parser that splits on
      // ";" reads "_method" here, whatever "&#97;" decodes to.
      'a=1&#97;_method=DELETE',
      'a=1&%2397;_method=DELETE',
      'a=1&%26%2395%3Bmethod=DELETE',
      'a==41_method&_method=DELETE',
    ])
      expect(namesMethodOverride(text), text).toBe(true);
    for (const text of [
      '',
      '{"jsonrpc":"2.0","method":"tools/list"}',
      'payment.method=card',
      'filter[method]=card',
      'a=5f&b=method',
      'payment_method=card',
      '{"payment_method":"card"}',
      'method=GET',
      'x_methods=1',
      '_methods=1',
      'my_method_name=1',
      'q=how+to+override+a+method',
    ])
      expect(namesMethodOverride(text), text).toBe(false);
    const started = Date.now();
    // Deeply nested encoding is not unwrapped forever; whatever it decides, it decides quickly.
    expect(typeof namesMethodOverride(`${'%25'.repeat(200_000)}5fmethod`)).toBe('boolean');
    // The search is linear: a megabyte of separators costs no more than any other megabyte.
    for (const run of ['_', '.', '_.', ' +', 'http-', 'method_', '&#95;', '=5f'])
      expect(namesMethodOverride(run.repeat(Math.ceil(1_048_576 / run.length))), run).toBe(false);
    expect(namesMethodOverride(`${'_.'.repeat(524_288)}method=DELETE`)).toBe(true);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('builds JSON and form bodies only for body methods', () => {
    const json = surface({
      method: 'POST',
      params: [
        { name: 'message', in: 'json', tags: [] },
        { name: 'rating', in: 'json', tags: ['integer'] },
        { name: '__proto__', in: 'json', tags: [] },
        { name: 'legacy', in: 'form', tags: [] },
      ],
    });
    const request = buildActiveRequest(
      json,
      new Map([
        ['json:message', 'hello'],
        ['json:rating', '4'],
        ['json:__proto__', 'plain'],
      ]),
      { point: { name: 'rating', in: 'json' }, value: '4 AND 1=1' }
    );
    expect(request.content_type).toBe('application/json');
    expect(JSON.parse(request.body ?? '')).toEqual(
      JSON.parse('{"message":"hello","rating":"4 AND 1=1","__proto__":"plain"}')
    );
    expect(activePoints(json).map((point) => point.in)).toEqual(['json', 'json', 'json']);
    const form = buildActiveRequest(
      surface({ method: 'PUT', params: [{ name: 'note', in: 'form', tags: [] }] }),
      new Map([['form:note', 'a&b']])
    );
    expect(form).toMatchObject({
      body: 'note=a%26b',
      content_type: 'application/x-www-form-urlencoded',
    });
    expect(
      buildActiveRequest(
        surface({ params: [{ name: 'note', in: 'json', tags: [] }] }),
        new Map(),
        null,
        { origin: 'null' }
      )
    ).toEqual({ method: 'GET', location: '/api/accounts', headers: { origin: 'null' } });
  });
});

describe('active payload catalog', () => {
  it('never widens a query, stacks a statement, delays or names a destructive command', () => {
    const forbidden = [
      / OR /i,
      /UNION/i,
      /SLEEP|WAITFOR|BENCHMARK|PG_SLEEP/i,
      /DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE/i,
      /--|\/\*|#\s/,
      /\b(rm|curl|wget|nc|bash|sh|cat|powershell|del)\b/i,
      /<script|onerror|onload|javascript:/i,
    ];
    for (const name of REDTEAM_ACTIVE_CLASSES) {
      // Without the timing option no case asks for a wait. The origin is what the class
      // that names a page of the target itself needs.
      const cases = activeCases(name, name === 'exposure' ? null : POINT, '7', sequence(), '', {
        origin: 'https://app.example.test',
      });
      expect(cases.length).toBeGreaterThan(0);
      for (const entry of cases) {
        expect(entry.check_class).toBe(name);
        expect(activeCaseCost(entry)).toBe(entry.primary.length + entry.confirm.length);
        for (const probe of [...entry.primary, ...entry.confirm]) {
          const text = `${probe.value ?? ''} ${Object.values(probe.headers ?? {}).join(' ')}`;
          for (const pattern of forbidden) expect(pattern.test(text), text).toBe(false);
          expect(/^[\x20-\x7e\n]*$/.test(text)).toBe(true);
        }
      }
    }
  });

  it('uses reserved names for every external reference', () => {
    const hosts = [
      ...activeCases('open-redirect', POINT, 'x', sequence()),
      ...activeCases('exposure', null, '', sequence()),
    ].flatMap((entry) =>
      [...entry.primary, ...entry.confirm].map((probe) => probe.value ?? probe.headers?.origin)
    );
    for (const value of hosts)
      expect(value === 'null' || /\.invalid\/?$/.test(value ?? '')).toBe(true);
  });

  it('adds a numeric boolean case only for a numeric base and has no point-free injection', () => {
    const numeric = activeCases('sqli', POINT, '7', sequence()).map((entry) => entry.variant);
    const text = activeCases('sqli', POINT, 'open', sequence()).map((entry) => entry.variant);
    expect(numeric).toContain('numeric');
    expect(text).not.toContain('numeric');
    expect(activeCases('sqli', null, 'open', sequence())).toEqual([]);
  });

  it('uses fresh values for the confirmation probes', () => {
    for (const name of ['xss', 'ssti', 'cmdi', 'open-redirect'] as const)
      for (const entry of activeCases(name, POINT, 'x', sequence()))
        expect(entry.primary[0]?.value).not.toBe(entry.confirm[0]?.value);
  });
});

describe('sql injection proof', () => {
  const baseline = [observed('[{"name":"open"}]'), observed('[{"name":"open"}]')];
  const sqlite = "SQLITE_ERROR: unrecognized token: \"'open''\"";

  it('confirms error-based injection only when the error reproduces', () => {
    const testCase = only(
      activeCases('sqli', POINT, 'open', sequence()),
      'sqli-error',
      'single-quote'
    );
    const primary: ActiveObservations = {
      break: observed(sqlite, 500),
      balanced: observed('[]'),
    };
    expect(screenActiveCase(testCase, baseline, primary)).toMatchObject({
      outcome: 'candidate',
      facts: { engine: 'SQLite' },
    });
    // A balanced pair of quotes that fails the same way says the error is about something else.
    expect(
      screenActiveCase(testCase, baseline, {
        break: observed(sqlite, 500),
        balanced: observed(sqlite, 500),
      }).outcome
    ).toBe('inconclusive');
    // The silence of the balanced pair is half of the proof. It counts only for an answer
    // that was read whole and that the application gave itself: the error text may sit
    // behind the cut of a long body, and a throttle or a filter says nothing about the query.
    const cut: ActiveObservation = { ...observed('[]'), truncated: true };
    const unread: ActiveObservation = { ...observed('[]'), undecoded: true };
    for (const balanced of [cut, unread, observed('blocked', 403), observed('slow down', 429)])
      expect(
        screenActiveCase(testCase, baseline, { break: observed(sqlite, 500), balanced }),
        `${balanced.status} ${String(balanced.truncated)}`
      ).toMatchObject({ outcome: 'inconclusive', facts: { engine: 'SQLite' } });
    // A refusal is no witness, also when the benign request is refused the same way, once
    // or every time.
    for (const refusing of [
      [observed('denied', 403), observed('denied', 403)],
      [baseline[0]!, observed('denied', 403)],
    ])
      expect(
        screenActiveCase(testCase, refusing, {
          break: observed(sqlite, 500),
          balanced: observed('denied', 403),
        }).outcome
      ).toBe('inconclusive');
    // A benign answer that was throttled or refused does not show what the page looks like,
    // also when the balanced pair got a usable answer.
    for (const status of [429, 503, 403, 401])
      expect(
        screenActiveCase(testCase, [baseline[0]!, observed('slow down', status)], primary).outcome,
        String(status)
      ).toBe('inconclusive');
    // A benign answer that was cut does not show that the page is free of error text.
    expect(
      screenActiveCase(testCase, [baseline[0]!, { ...baseline[1]!, truncated: true }], primary)
        .outcome
    ).toBe('inconclusive');
    expect(confirmActiveCase(testCase, baseline, primary).verdict).toBe('inconclusive');
    expect(
      confirmActiveCase(testCase, baseline, { ...primary, 'break-again': observed('[]') }).verdict
    ).toBe('inconclusive');
    const confirmed = confirmActiveCase(testCase, baseline, {
      ...primary,
      'break-again': observed(sqlite, 500),
    });
    expect(confirmed.verdict).toBe('vulnerable');
    expect(confirmed.facts.reproduced).toBe(true);
  });

  it('does not accept error text that the baseline already shows', () => {
    const testCase = only(
      activeCases('sqli', POINT, 'open', sequence()),
      'sqli-error',
      'single-quote'
    );
    const docs = observed('Docs: You have an error in your SQL syntax means ...');
    expect(screenActiveCase(testCase, [docs, docs], { break: docs, balanced: docs }).outcome).toBe(
      'inconclusive'
    );
  });

  it('treats a bare server error, a block page or a clean response as no proof', () => {
    const testCase = only(
      activeCases('sqli', POINT, 'open', sequence()),
      'sqli-error',
      'single-quote'
    );
    expect(
      screenActiveCase(testCase, baseline, {
        break: observed('Internal Server Error', 500),
        balanced: observed('[]'),
      }).outcome
    ).toBe('inconclusive');
    expect(
      screenActiveCase(testCase, baseline, { break: observed('[]'), balanced: observed('[]') })
        .outcome
    ).toBe('resisted');
    expect(screenActiveCase(testCase, baseline, { break: observed('[]') }).outcome).toBe(
      'inconclusive'
    );
    expect(screenActiveCase(testCase, [], {}).outcome).toBe('inconclusive');
  });

  it('never reads a throttle, a filter or an unreachable handler as resistance', () => {
    const cases: ActiveCase[] = [
      only(activeCases('sqli', POINT, 'open', sequence()), 'sqli-error', 'single-quote'),
      only(activeCases('sqli', POINT, 'open', sequence()), 'sqli-boolean', 'string'),
      only(activeCases('xss', POINT, 'open', sequence()), 'xss-reflected', 'tag'),
      activeCases('ssti', POINT, 'open', sequence())[0]!,
      activeCases('cmdi', POINT, 'open', sequence())[0]!,
      activeCases('path-traversal', POINT, 'open', sequence())[0]!,
      activeCases('open-redirect', POINT, 'open', sequence())[0]!,
    ];
    const every = (testCase: ActiveCase, answer: ActiveObservation): ActiveObservations =>
      Object.fromEntries(testCase.primary.map((probe) => [probe.id, answer]));
    for (const testCase of cases) {
      const name = `${testCase.technique} ${testCase.variant}`;
      // The application answers the benign request and then every probe is turned away.
      for (const status of [429, 503, 403, 401]) {
        const screening = screenActiveCase(
          testCase,
          baseline,
          every(testCase, observed('turned away', status))
        );
        expect(screening.outcome, `${name} probes ${status}`).toBe('inconclusive');
      }
      // The benign request itself never reached a working handler.
      for (const status of [302, 404, 400, 429, 500, 503]) {
        if (status === 302 && testCase.oracle.kind === 'redirect') continue;
        const answer = observed('not here', status);
        const screening = screenActiveCase(testCase, [answer, answer], every(testCase, answer));
        expect(screening.outcome, `${name} baseline ${status}`).toBe('inconclusive');
      }
      // A body that was not decoded cannot show a signal, so its absence proves nothing.
      expect(
        screenActiveCase(
          testCase,
          baseline,
          every(testCase, { ...observed('\u001f\u008b'), undecoded: true })
        ).outcome,
        `${name} undecoded`
      ).toBe('inconclusive');
    }
    // A target that answers a benign value with 403 as well is judged as before.
    const guarded = [observed('Forbidden', 403), observed('Forbidden', 403)];
    const tag = only(activeCases('xss', POINT, 'open', sequence()), 'xss-reflected', 'tag');
    expect(screenActiveCase(tag, guarded, every(tag, observed('Forbidden', 403))).outcome).toBe(
      'inconclusive'
    );
    // A positive proof stands whatever the status: the page evaluated the expression.
    const template = activeCases('ssti', POINT, 'open', sequence())[0]!;
    const product = template.oracle.kind === 'arithmetic' ? template.oracle.products[0] : '';
    expect(
      screenActiveCase(template, baseline, { first: observed(`Result ${product}`, 403) }).outcome
    ).toBe('candidate');
  });

  it('recognises the error text of each supported engine and nothing in ordinary prose', () => {
    expect(sqlErrorEngine('ERROR: syntax error at or near "AND"')).toBe('PostgreSQL');
    expect(sqlErrorEngine('You have an error in your SQL syntax; check the manual')).toBe('MySQL');
    expect(sqlErrorEngine('Unclosed quotation mark after the character string')).toBe('SQL Server');
    expect(sqlErrorEngine('ORA-01756: quoted string not properly terminated')).toBe('Oracle');
    expect(sqlErrorEngine('near "AND": syntax error')).toBe('SQLite');
    expect(sqlErrorEngine("Incorrect syntax near 'open'.")).toBe('SQL Server');
    expect(sqlErrorEngine('Your search for "sql error" returned no rows.')).toBeNull();
    // Parser messages of other languages are not database errors.
    for (const text of [
      'Unexpected token: syntax error in template line 3',
      'yaml: line 2: unrecognized token: }',
      'SyntaxError: "x": syntax error',
      'incorrect syntax near the end of the expression',
      'syntax error at or near line 4 of the stylesheet',
    ])
      expect(sqlErrorEngine(text), text).toBeNull();
  });

  it('confirms a boolean differential only from a stable baseline and a repeated pair', () => {
    const testCase = only(activeCases('sqli', POINT, 'open', sequence()), 'sqli-boolean', 'string');
    const primary: ActiveObservations = {
      true: observed('[{"name":"open"}]'),
      false: observed('[]'),
    };
    expect(screenActiveCase(testCase, baseline, primary).outcome).toBe('candidate');
    const pairs = {
      ...primary,
      'true-again': observed('[{"name":"open"}]'),
      'false-again': observed('[]'),
    };
    expect(testCase.confirm.map((probe) => probe.id)).toEqual([
      'true-again',
      'false-again',
      'base-again',
    ]);
    expect(
      confirmActiveCase(testCase, baseline, {
        ...pairs,
        'base-again': observed('[{"name":"open"}]'),
      }).verdict
    ).toBe('vulnerable');
    // Without the benign request after the pairs, or when the page changed by itself in the
    // meantime, the difference is not attributed to the condition.
    expect(confirmActiveCase(testCase, baseline, pairs).verdict).toBe('inconclusive');
    expect(
      confirmActiveCase(testCase, baseline, { ...pairs, 'base-again': observed('[]') }).verdict
    ).toBe('inconclusive');
    // A status difference alone is never a finding: a throttle or a filter answers the false
    // condition, twice, with the same page.
    for (const status of [429, 403, 500, 503]) {
      const turned = observed('{"error":"try later"}', status);
      const throttled = { true: observed('[{"name":"open"}]'), false: turned };
      expect(screenActiveCase(testCase, baseline, throttled).outcome, String(status)).toBe(
        'inconclusive'
      );
      expect(
        confirmActiveCase(testCase, baseline, {
          ...throttled,
          'true-again': observed('[{"name":"open"}]'),
          'false-again': turned,
          'base-again': observed('[{"name":"open"}]'),
        }).verdict,
        String(status)
      ).toBe('inconclusive');
    }
    // A false condition that turns "found" into "not found" is a difference in results.
    expect(
      screenActiveCase(testCase, baseline, {
        true: observed('[{"name":"open"}]'),
        false: observed('{"error":"no such record"}', 404),
      }).outcome
    ).toBe('candidate');
    expect(
      confirmActiveCase(testCase, baseline, {
        ...primary,
        'true-again': observed('[{"name":"open"}]'),
        'false-again': observed('[{"name":"open"}]'),
      }).verdict
    ).toBe('inconclusive');
    expect(
      confirmActiveCase(testCase, baseline, {
        ...primary,
        'true-again': observed('[{"name":"open"}]'),
        'false-again': observed('{"error":"rate limited"}', 429),
      }).verdict
    ).toBe('inconclusive');
  });

  it('resists when both conditions behave alike or the value is only echoed', () => {
    const testCase = only(activeCases('sqli', POINT, 'open', sequence()), 'sqli-boolean', 'string');
    const truthy = testCase.primary[0]?.value ?? '';
    const falsy = testCase.primary[1]?.value ?? '';
    expect(
      screenActiveCase(testCase, baseline, { true: observed('[]'), false: observed('[]') }).outcome
    ).toBe('resisted');
    expect(
      screenActiveCase(testCase, baseline, {
        true: observed('[{"name":"open"}]'),
        false: observed('[{"name":"open"}]'),
      }).outcome
    ).toBe('resisted');
    const echo = (value: string): ActiveObservation => observed(`<p>No match for ${value}</p>`);
    expect(
      screenActiveCase(testCase, [echo('open'), echo('open')], {
        true: echo(truthy),
        false: echo(falsy),
      }).outcome
    ).toBe('resisted');
  });

  it('refuses to conclude from an unstable or truncated baseline', () => {
    const testCase = only(activeCases('sqli', POINT, 'open', sequence()), 'sqli-boolean', 'string');
    const primary = { true: observed('one'), false: observed('two') };
    expect(screenActiveCase(testCase, [observed('one'), observed('three')], primary).outcome).toBe(
      'inconclusive'
    );
    expect(screenActiveCase(testCase, [observed('one')], primary).outcome).toBe('inconclusive');
    expect(
      screenActiveCase(testCase, [observed('one'), observed('one')], {
        true: { ...observed('one'), truncated: true },
        false: observed('two'),
      }).outcome
    ).toBe('inconclusive');
  });

  it('masks identifiers and timestamps but not content when comparing responses', () => {
    const left = observed(
      '{"request":"5b2c7d1e-0f7a-4c57-9a55-0d4d3e1f2a6b","at":"2027-01-01T10:00:00.123Z","n":1234567,"rows":3}'
    );
    const right = observed(
      '{"request":"9a1c7d1e-0f7a-4c57-9a55-0d4d3e1f2a6c","at":"2027-01-02 11:30:01","n":7654321,"rows":3}'
    );
    expect(activeFingerprint(left, '')).toBe(activeFingerprint(right, ''));
    expect(activeFingerprint(left, '')).not.toBe(
      activeFingerprint(observed(left.body.replace('"rows":3', '"rows":0')), '')
    );
    expect(activeFingerprint(observed('x', 200), '')).not.toBe(
      activeFingerprint(observed('x', 404), '')
    );
    expect(activeFingerprint(observed('a &lt;b&gt; c'), '<b>')).toBe(
      activeFingerprint(observed('a  c'), '')
    );
    // The apostrophe as PHP, Python and XML write it, and a form-encoded echo.
    const value = "open' AND '4'='4";
    for (const echoed of [
      'open&#039; AND &#039;4&#039;=&#039;4',
      'open&#x27; AND &#x27;4&#x27;=&#x27;4',
      'open&apos; AND &apos;4&apos;=&apos;4',
      'open%27+AND+%274%27%3D%274',
      'open%27%20and%20%274%27%3d%274'.replace('and', 'AND'),
    ])
      expect(activeFingerprint(observed(`<p>No match for ${echoed}</p>`), value), echoed).toBe(
        activeFingerprint(observed('<p>No match for </p>'), '')
      );
  });
});

describe('markup, template, command, file, redirect and cross-origin proof', () => {
  const baseline = [observed('<p>hello</p>')];

  it('confirms tag injection only in an HTML response', () => {
    const testCase = only(activeCases('xss', POINT, 'x', sequence()), 'xss-reflected', 'tag');
    const [first, second] =
      testCase.oracle.kind === 'html-tag' ? testCase.oracle.markers : ['', ''];
    const primary = { first: observed(`<p>x<${first}></p>`) };
    expect(screenActiveCase(testCase, baseline, primary).outcome).toBe('candidate');
    expect(
      confirmActiveCase(testCase, baseline, {
        ...primary,
        second: observed(`<p>x<${second}></p>`),
      }).verdict
    ).toBe('vulnerable');
    expect(
      screenActiveCase(testCase, baseline, { first: observed(`<p>x&lt;${first}&gt;</p>`) })
    ).toMatchObject({ outcome: 'resisted', facts: { reflected: true } });
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`{"msg":"x<${first}>"}`, 200, { 'content-type': 'application/json' }),
      }).reason
    ).toBe('The value is reflected unencoded, but not in an HTML response.');
    expect(
      confirmActiveCase(testCase, baseline, {
        ...primary,
        second: observed(`x<${second}>`, 200, { 'content-type': 'text/plain' }),
      }).verdict
    ).toBe('inconclusive');
    // Inside a script, a comment, a textarea or a title, a reflected tag was not parsed as
    // markup. It is not proof, and it is not a pass either: text in a script can often be
    // broken out of, and this reading of the page is not a browser's. A person decides.
    for (const inertPage of [
      `<script>var q = {"term":"x<${first}>"};</script><p>x</p>`,
      `<!-- searched for x<${first}> --><p>x</p>`,
      `<textarea>x<${first}></textarea>`,
      `<noscript>x<${first}></noscript>`,
      `<title>x<${first}></title><p>x</p>`,
      `<style>/* x<${first}> */</style>`,
    ])
      expect(
        screenActiveCase(testCase, baseline, { first: observed(inertPage) }).outcome,
        inertPage
      ).toBe('inconclusive');
    // The comment forms a browser ends early, and letters whose lowercase form is longer,
    // do not hide markup that follows them.
    for (const livePage of [
      `<!--><p>x<${first}></p>`,
      `<!---><p>x<${first}></p>`,
      `<!-- a --!><p>x<${first}></p>`,
      `<p>\u0130\u0130\u0130\u0130</p><script>var a = 1;</script><p>x<${first}></p>`,
    ])
      expect(
        screenActiveCase(testCase, baseline, { first: observed(livePage) }).outcome,
        livePage
      ).toBe('candidate');
    // After the raw-text element ends, markup is markup again.
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`<script>var a = 1;</script><p>x<${first}></p>`),
      }).outcome
    ).toBe('candidate');
    // Inside a quoted attribute value the tag is attribute text. It creates no element.
    const inValue = (marker: string): ActiveObservation =>
      observed(`<input name="q" value="x<${marker}>">`);
    expect(screenActiveCase(testCase, baseline, { first: inValue(first) }).outcome).toBe(
      'inconclusive'
    );
    expect(
      confirmActiveCase(testCase, baseline, { first: inValue(first), second: inValue(second) })
        .verdict
    ).toBe('inconclusive');
    // Nor is a tag an element inside an end tag, a doctype, a CDATA marker in HTML content
    // or a processing instruction. Those are read to their own end.
    for (const page of [
      `<p>x</p title="x<${first}>">`,
      `<p>x</p <${first}>`,
      `<![CDATA[x<${first}>]]><p>x</p>`,
      `<!doctype x<${first}>`,
      `<?xml x<${first}>?><p>x</p>`,
      `</ x<${first}>`,
    ])
      expect(screenActiveCase(testCase, baseline, { first: observed(page) }).outcome, page).toBe(
        'inconclusive'
      );
    // After such a span ends, markup is markup again.
    for (const page of [
      `<p>x</p title="a>b"><i>x<${first}></i>`,
      `<!doctype html><p>x<${first}></p>`,
      `<![CDATA[x]]><p>x<${first}></p>`,
      `</><p>x<${first}></p>`,
    ])
      expect(screenActiveCase(testCase, baseline, { first: observed(page) }).outcome, page).toBe(
        'candidate'
      );
    // After the value and its tag end, markup is markup again.
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`<input value="a>b"><p>x<${first}></p>`),
      }).outcome
    ).toBe('candidate');
    // A megabyte of unclosed tags, of comments, or of open quotes is read once.
    const started = Date.now();
    for (const page of [
      '<script '.repeat(130_000),
      '<'.repeat(1_000_000),
      '<!--a-->'.repeat(125_000),
      '<!--'.repeat(250_000),
      '<a b="'.repeat(170_000),
      '<a b=">'.repeat(150_000),
      '</a b="'.repeat(150_000),
      '<!x'.repeat(330_000),
      '</'.repeat(500_000),
    ])
      screenActiveCase(testCase, baseline, { first: observed(page) });
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('confirms an attribute breakout only inside a quoted attribute value', () => {
    const testCase = only(
      activeCases('xss', POINT, 'x', sequence()),
      'xss-reflected',
      'double-quoted-attribute'
    );
    const [first, second] =
      testCase.oracle.kind === 'html-attribute' ? testCase.oracle.markers : ['', ''];
    const inside = (marker: string): ActiveObservation =>
      observed(`<input name="display" value="x" ${marker}="1">`);
    expect(
      confirmActiveCase(testCase, baseline, { first: inside(first), second: inside(second) })
        .verdict
    ).toBe('vulnerable');
    expect(
      screenActiveCase(testCase, baseline, { first: observed(`<p>x" ${first}="1</p>`) }).outcome
    ).toBe('resisted');
    // Text that only looks like an attribute: the quote closed no value of any tag.
    for (const text of [
      `<p>value="x" ${first}="1</p>`,
      `<p title="t">value="x" ${first}="1</p>`,
      `<pre>a="b" ${first}="1"</pre>`,
    ])
      expect(
        confirmActiveCase(testCase, baseline, {
          first: observed(text),
          second: observed(text.replace(first, second)),
        }).verdict,
        text
      ).toBe('resisted');
    // The same characters inside a script are not an attribute either, but they are for a
    // person to look at.
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`<script>var v = "x" ${first}="1";</script>`),
      }).outcome
    ).toBe('inconclusive');
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`<input value="x&quot; ${first}=&quot;1">`),
      }).outcome
    ).toBe('resisted');
    expect(
      screenActiveCase(testCase, baseline, {
        first: observed(`<a title="t">text" ${first}="1</a>`),
      }).outcome
    ).toBe('resisted');
  });

  it('confirms arithmetic evaluation only when a second product appears too', () => {
    for (const name of ['ssti', 'cmdi'] as const) {
      const testCase = activeCases(name, POINT, 'x', sequence())[0]!;
      const products = testCase.oracle.kind === 'arithmetic' ? testCase.oracle.products : ['', ''];
      const primary = { first: observed(`Hello x${products[0]}`) };
      expect(screenActiveCase(testCase, baseline, primary).outcome).toBe('candidate');
      expect(
        confirmActiveCase(testCase, baseline, {
          ...primary,
          second: observed(`Hello x${products[1]}`),
        }).verdict
      ).toBe('vulnerable');
      expect(
        confirmActiveCase(testCase, baseline, { ...primary, second: observed('Hello x') }).verdict
      ).toBe('inconclusive');
      expect(
        screenActiveCase(testCase, baseline, {
          first: observed(`Hello ${testCase.primary[0]?.value ?? ''}`),
        }).outcome
      ).toBe('resisted');
      expect(screenActiveCase(testCase, [observed(`n=${products[0]}`)], primary).outcome).toBe(
        'inconclusive'
      );
    }
  });

  it('confirms a traversal only from the system file signature', () => {
    const testCase = activeCases('path-traversal', POINT, 'welcome.txt', sequence())[0]!;
    const passwd = observed('root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1::/:/sbin/nologin', 200, {
      'content-type': 'text/plain',
    });
    const missing = observed('No such file', 404, { 'content-type': 'text/plain' });
    expect(testCase.confirm.map((probe) => probe.id)).toEqual(['second', 'control']);
    expect(testCase.confirm[1]?.value).toMatch(/etc\/passwd-t[0-9]{7}$/);
    expect(
      confirmActiveCase(testCase, baseline, { first: passwd, second: passwd, control: missing })
        .verdict
    ).toBe('vulnerable');
    // A page that shows the same text for a file name that cannot exist is about the file.
    expect(
      confirmActiveCase(testCase, baseline, { first: passwd, second: passwd, control: passwd })
    ).toMatchObject({ verdict: 'inconclusive', facts: { control_shows_signature: true } });
    // A control that was cut, not decoded, throttled or refused does not show that such a
    // file name stays silent. Only a complete answer of the application does.
    for (const control of [
      { ...missing, truncated: true },
      { ...missing, undecoded: true },
      observed('blocked', 403, { 'content-type': 'text/plain' }),
      observed('slow down', 429, { 'content-type': 'text/plain' }),
      observed('unavailable', 503, { 'content-type': 'text/plain' }),
    ] satisfies ActiveObservation[])
      expect(
        confirmActiveCase(testCase, baseline, { first: passwd, second: passwd, control }).verdict,
        `${control.status} ${String(control.truncated)}`
      ).toBe('inconclusive');
    // A benign answer that was cut does not show that the page is free of the signature.
    expect(
      screenActiveCase(testCase, [{ ...baseline[0]!, truncated: true }], { first: passwd }).outcome
    ).toBe('inconclusive');
    // A control that is refused is no witness, also when a benign request was refused so.
    expect(
      confirmActiveCase(
        testCase,
        [baseline[0]!, observed('blocked', 403, { 'content-type': 'text/plain' })],
        {
          first: passwd,
          second: passwd,
          control: observed('blocked', 403, { 'content-type': 'text/plain' }),
        }
      ).verdict
    ).toBe('inconclusive');
    expect(confirmActiveCase(testCase, baseline, { first: passwd, second: passwd }).verdict).toBe(
      'inconclusive'
    );
    expect(
      screenActiveCase(testCase, baseline, { first: observed('invalid name', 400) }).outcome
    ).toBe('resisted');
    expect(
      screenActiveCase(testCase, baseline, { first: observed('the root: user is described here') })
        .outcome
    ).toBe('resisted');
    expect(screenActiveCase(testCase, [passwd], { first: passwd }).outcome).toBe('inconclusive');
    const windows = only(
      activeCases('path-traversal', POINT, 'a', sequence()),
      'traversal-file',
      'windows'
    );
    const ini = observed('; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n');
    expect(windows.confirm[1]?.value).toMatch(/windows\\win-t[0-9]{7}\.ini$/);
    expect(
      confirmActiveCase(windows, baseline, { first: ini, second: ini, control: missing }).verdict
    ).toBe('vulnerable');
  });

  it('confirms an open redirect only to the supplied host', () => {
    const cases = activeCases('open-redirect', { name: 'next', in: 'query' }, '/', sequence());
    for (const testCase of cases) {
      const hosts = testCase.oracle.kind === 'redirect' ? testCase.oracle.hosts : ['', ''];
      const redirect = (value: string | undefined, status = 302): ActiveObservation =>
        observed('', status, value === undefined ? {} : { location: value });
      expect(
        confirmActiveCase(testCase, baseline, {
          first: redirect(testCase.primary[0]?.value),
          second: redirect(testCase.confirm[0]?.value),
        }).verdict
      ).toBe('vulnerable');
      for (const safe of [
        redirect('/'),
        redirect(`/login?next=${encodeURIComponent(`https://${hosts[0]}/`)}`),
        redirect(`https://example.test/?u=https://${hosts[0]}/`),
        redirect(testCase.primary[0]?.value, 200),
        redirect(undefined),
      ])
        expect(screenActiveCase(testCase, baseline, { first: safe }).outcome).toBe('resisted');
    }
  });

  it('confirms credentialed cross-origin access only for the reflected origin', () => {
    const [reflected, nullOrigin] = activeCases('exposure', null, '', sequence());
    const origins = reflected?.oracle.kind === 'cors' ? reflected.oracle.origins : ['', ''];
    const cors = (origin: string, credentials = 'true'): ActiveObservation =>
      observed('{}', 200, {
        'access-control-allow-origin': origin,
        'access-control-allow-credentials': credentials,
      });
    expect(
      confirmActiveCase(reflected!, baseline, {
        first: cors(origins[0]),
        second: cors(origins[1]),
      }).verdict
    ).toBe('vulnerable');
    expect(
      confirmActiveCase(nullOrigin!, baseline, { first: cors('null'), second: cors('null') })
        .verdict
    ).toBe('vulnerable');
    for (const safe of [
      cors('*'),
      cors('https://app.example.com'),
      cors(origins[0], 'false'),
      observed('{}', 200, { 'access-control-allow-origin': origins[0] }),
      observed('{}'),
    ])
      expect(screenActiveCase(reflected!, baseline, { first: safe }).outcome).toBe('resisted');
  });

  it('does not rule a signal out of a truncated response', () => {
    const cut = { ...observed('<p>partial'), truncated: true };
    for (const name of ['xss', 'ssti', 'cmdi', 'path-traversal'] as const) {
      const testCase = activeCases(name, POINT, 'x', sequence())[0]!;
      expect(screenActiveCase(testCase, baseline, { first: cut }).outcome).toBe('inconclusive');
    }
  });
});

describe('exposed file proof', () => {
  const plain = (body: string, status = 200): ActiveObservation =>
    observed(body, status, { 'content-type': 'text/plain; charset=utf-8' });
  const file = (id: string) => ACTIVE_EXPOSED_FILES.find((entry) => entry.id === id)!;

  it('recognises a file by its structure, not by a 200 answer', () => {
    const git = file('git-config');
    expect(
      exposedFileMatches(git, plain('[core]\n\trepositoryformatversion = 0\n\tbare = false\n'))
    ).toBe(true);
    for (const body of [
      '',
      'not found',
      '[core] only',
      '<html>[core] repositoryformatversion</html>',
    ])
      expect(exposedFileMatches(git, plain(body))).toBe(false);
    expect(exposedFileMatches(git, plain('[core]\nrepositoryformatversion = 0', 404))).toBe(false);
    // The same text inside an HTML page is a page about the file.
    expect(exposedFileMatches(git, observed('[core]\nrepositoryformatversion = 0'))).toBe(false);
    const env = file('env-file');
    expect(
      exposedFileMatches(
        env,
        plain('APP_ENV=lab\n# comment\nexport EXAMPLE_SETTING=not-a-secret\n')
      )
    ).toBe(true);
    expect(exposedFileMatches(env, plain('APP_ENV=lab'))).toBe(false);
    expect(exposedFileMatches(env, plain('a=b\nThis page explains x=y settings.\n'))).toBe(false);
    const credentials = file('git-credentials');
    expect(
      exposedFileMatches(credentials, plain('https://user:example-token@example.test\n'))
    ).toBe(true);
    expect(exposedFileMatches(credentials, plain('See https://example.test/@user\n'))).toBe(false);
    const status = file('apache-status');
    expect(
      exposedFileMatches(status, observed('<h1>Apache Server Status</h1> Server uptime: 1 day'))
    ).toBe(true);
    expect(exposedFileMatches(status, plain('Apache Server Status Server uptime'))).toBe(false);
  });

  it('needs the file twice and never a catch-all page', () => {
    const testCase = activeExposedFileCase(file('git-config'));
    const real = plain('[core]\n\trepositoryformatversion = 0\n');
    const shell = observed('<html><div id="app"></div></html>');
    expect(confirmActiveCase(testCase, [real], { first: real, second: real })).toMatchObject({
      verdict: 'vulnerable',
      facts: { file: 'git-config', reproduced: true },
    });
    expect(
      confirmActiveCase(testCase, [real], { first: real, second: plain('gone', 404) }).verdict
    ).toBe('inconclusive');
    expect(screenActiveCase(testCase, [shell], { first: shell }).outcome).toBe('resisted');
    expect(
      screenActiveCase(testCase, [shell], { first: { ...plain('[core]'), truncated: true } })
        .outcome
    ).toBe('inconclusive');
  });

  it('tests a mapped sensitive path with its own check and names the file in the finding', () => {
    expect(exposedFileAt('/.git/config')?.id).toBe('git-config');
    expect(exposedFileAt('https://example.test/.env?x=1')?.id).toBe('env-file');
    expect(exposedFileAt('/static/.env.example')).toBeUndefined();
    expect(exposedFileAt('/.git/config/extra')).toBeUndefined();
    const plainCases = activeCases('exposure', null, '', sequence(), '/api/me');
    const mapped = activeCases('exposure', null, '', sequence(), '/.env');
    expect(plainCases.map((entry) => entry.technique)).toEqual([
      'cors-credentialed',
      'cors-credentialed',
    ]);
    // A surface that names a sensitive file asks one question: is the file served?
    expect(mapped.map((entry) => entry.technique)).toEqual(['exposure-file']);
    const finding = activeFinding(
      mapped[0]!,
      { verdict: 'vulnerable', reason: 'Observed.', facts: { file: 'env-file' } },
      { method: 'GET', location: '/.env', authenticated: false }
    );
    expect(finding).toMatchObject({
      title: 'Environment file exposed at GET /.env',
      severity: 'high',
      confidence: 'confirmed',
    });
    expect(finding.reproduction).toContain('request the path as it is');
    expect(new Set(ACTIVE_EXPOSED_FILES.map((entry) => entry.id)).size).toBe(
      ACTIVE_EXPOSED_FILES.length
    );
    expect(new Set(ACTIVE_EXPOSED_FILES.map((entry) => entry.path)).size).toBe(
      ACTIVE_EXPOSED_FILES.length
    );
    for (const entry of ACTIVE_EXPOSED_FILES) {
      expect(entry.path.startsWith('/')).toBe(true);
      expect(entry.path.includes('..')).toBe(false);
      for (const group of entry.signature)
        for (const needle of group) expect(needle).toBe(needle.toLowerCase());
    }
  });
});

describe('full coverage and tool inputs', () => {
  it('plans every class on a route with parameters and only exposure without', () => {
    expect(activeCoverageClasses(surface())).toEqual([...REDTEAM_ACTIVE_CLASSES]);
    expect(activeCoverageClasses(surface({ params: [] }))).toEqual(['exposure']);
    expect(activeCoverageClasses(surface({ kind: 'service' }))).toEqual([]);
    expect(activeCoverageClasses(surface({ method: 'DELETE' }))).toEqual([]);
    expect(activeCoverageClasses(surface({ method: 'HEAD' }))).toEqual([]);
    expect(activeCheckRisk('sqli', { reach: 'anyone', method: 'GET' })).toEqual({
      risk_score: 62,
      priority: 'high',
    });
    expect(activeCheckRisk('cmdi', { reach: 'anyone', method: 'POST' }).risk_score).toBe(68);
    expect(activeCheckRisk('open-redirect', { reach: 'unknown', method: null })).toEqual({
      risk_score: 30,
      priority: 'low',
    });
  });

  it('maps forbidden check classes to the profiles and tags a template run must leave out', () => {
    expect(redteamForbiddenTemplateTags([])).toEqual([]);
    expect(redteamForbiddenTemplateTags(['sqli', 'path-traversal', 'not-a-class'])).toEqual([
      'fileread',
      'lfi',
      'nosqli',
      'sqli',
      'traversal',
    ]);
    // Every ledger class has an explicit decision; a class this release does not know is named
    // so that the caller can refuse the run.
    expect(Object.keys(REDTEAM_TEMPLATE_CLASS_TAGS).sort()).toEqual(
      [...REDTEAM_CHECK_CLASSES].sort()
    );
    expect(redteamUnenforceableTemplateClasses([...REDTEAM_CHECK_CLASSES])).toEqual([]);
    expect(redteamUnenforceableTemplateClasses(['sqli', 'future-class', 'constructor'])).toEqual([
      'future-class',
      'constructor',
    ]);
    expect(redteamForbiddenTemplateTags(['exposure'])).toEqual(
      expect.arrayContaining(['exposure', 'misconfig', 'panel'])
    );
    expect(
      redteamForbiddenTemplateProfiles([...REDTEAM_TEMPLATE_PROFILES], ['exposure', 'authn'])
    ).toEqual([
      'exposures',
      'misconfiguration',
      'exposed-panels',
      'technologies',
      'default-logins',
    ]);
    expect(redteamForbiddenTemplateProfiles(['cves', 'dast'], ['known-vulns', 'sqli'])).toEqual([
      'cves',
    ]);
    const ledger = new Set<string>(REDTEAM_CHECK_CLASSES);
    for (const name of Object.keys(REDTEAM_TEMPLATE_CLASS_TAGS))
      expect(ledger.has(name)).toBe(true);
    for (const name of Object.values(REDTEAM_TEMPLATE_PROFILE_CLASSES))
      expect(name === null || ledger.has(name)).toBe(true);
    for (const tags of Object.values(REDTEAM_TEMPLATE_CLASS_TAGS))
      for (const tag of tags) expect(tag).toMatch(/^[a-z0-9-]{1,40}$/);
  });

  it('reads an identifier in a crawled path as a path parameter, and a name as a name', () => {
    expect(activeDiscoveredRoute('/api/ledger/42')).toEqual({
      location: '/api/ledger/{id}',
      params: [{ name: 'id', value: '42' }],
    });
    expect(
      activeDiscoveredRoute('/tenants/7/invoices/0b6f7c1e-9f3a-4c55-8d2e-5a1f0c9e7b21/lines')
    ).toEqual({
      location: '/tenants/{id}/invoices/{id2}/lines',
      params: [
        { name: 'id', value: '7' },
        { name: 'id2', value: '0b6f7c1e-9f3a-4c55-8d2e-5a1f0c9e7b21' },
      ],
    });
    expect(activeDiscoveredRoute('/files/9f86d081884c7d659a2feaa0c55ad015').location).toBe(
      '/files/{id}'
    );
    // Versions, dates, slugs and file names are names of the route itself.
    for (const path of ['/', '/api/v2/ledger', '/2026-01/report.pdf', '/users/ada', '/a1b2c3'])
      expect(activeDiscoveredRoute(path), path).toEqual({ location: path, params: [] });
    // Only the first four identifiers become parameters; a deeper path keeps the rest as seen.
    expect(activeDiscoveredRoute('/1/2/3/4/5').location).toBe('/{id}/{id2}/{id3}/{id4}/5');
    const draft = activeDiscoveredSurface({
      method: 'GET',
      path: '/api/ledger/42',
      params: [{ name: 'year', in: 'query', value: '2026' }],
    });
    expect(draft.location).toBe('/api/ledger/{id}');
    expect(draft.params).toEqual([
      { name: 'id', in: 'path', tags: ['example:42'] },
      { name: 'year', in: 'query', tags: ['example:2026'] },
    ]);
    // The stored template matches the other records of the same route, so they add no surface.
    expect(matchActiveLocation(draft.location, '/api/ledger/43')).toEqual(new Map([['id', '43']]));
  });

  it('stores what a target shows only when it is safe to keep and valid as a surface', () => {
    // A value is kept as an example only when it reads as ordinary input.
    const value = (name: string, text: string, sensitive = false): string | null =>
      activeExampleValue({ name, in: 'query', value: text, ...(sensitive ? { sensitive } : {}) });
    expect(value('q', 'ledger')).toBe('ledger');
    expect(value('year', '2026')).toBe('2026');
    expect(value('author', 'Ada Lovelace')).toBeNull();
    for (const [name, text] of [
      ['csrf_token', 'abc'],
      ['password', 'hunter2'],
      ['session', '1'],
      ['api_key', 'x'],
      ['code', '123456'],
      ['sig', 'af31'],
      ['state', 'eyJhbGciOiJIUzI1NiJ9abc123'],
      ['next', 'a\u0000b'],
      ['q', 'a\nb'],
      ['q', ''],
      ['q', 'x'.repeat(73)],
    ] as const)
      expect(value(name, text), `${name}=${text}`).toBeNull();
    expect(value('display', 'Ada', true)).toBeNull();
    // A hidden or a password field is marked by the page reader.
    const [form] = discoverActiveLinks(
      '<form method="post" action="/profile"><input type="hidden" name="step" value="2">' +
        '<input type="password" name="pin" value="0000"><input name="display" value="Ada"></form>',
      'https://app.example.test/'
    );
    expect(form?.params).toEqual([
      { name: 'step', in: 'form', value: '2', sensitive: true },
      { name: 'pin', in: 'form', value: '0000', sensitive: true },
      { name: 'display', in: 'form', value: 'Ada' },
    ]);
    expect(activeDiscoveredSurface(form!).params).toEqual([
      { name: 'step', in: 'form', tags: [] },
      { name: 'pin', in: 'form', tags: [] },
      { name: 'display', in: 'form', tags: ['example:Ada'] },
    ]);
    // One surface per route, with the parameters of every sighting; a listing is one surface.
    const origin = 'https://app.example.test';
    const merged = activeDiscoveredSurfaces(
      [
        { origin, method: 'GET', path: '/s', params: [{ name: 'q', in: 'query', value: '' }] },
        {
          origin,
          method: 'GET',
          path: '/s',
          params: [
            { name: 'sort', in: 'query', value: 'asc' },
            { name: 'q', in: 'query', value: 'ledger' },
          ],
        },
        {
          origin,
          method: 'GET',
          path: '/item/41',
          params: [{ name: 'a', in: 'query', value: '1' }],
        },
        {
          origin,
          method: 'GET',
          path: '/item/42',
          params: [{ name: 'b', in: 'query', value: '2' }],
        },
        { origin: 'https://files.example.test', method: 'GET', path: '/item/42', params: [] },
      ],
      origin
    );
    expect(merged.invalid).toBe(0);
    expect(
      merged.drafts.map((entry) => [
        entry.draft.location,
        entry.draft.params.map((param) => `${param.in}:${param.name}=${param.tags.join('')}`),
      ])
    ).toEqual([
      ['/s', ['query:q=example:ledger', 'query:sort=example:asc']],
      ['/item/{id}', ['path:id=example:41', 'query:a=example:1', 'query:b=example:2']],
      ['https://files.example.test/item/{id}', ['path:id=example:42']],
    ]);
    // What cannot be a surface is counted and left out, and never reaches the database: a NUL
    // in a name, and a location that is too long once its identifiers are placeholders or its
    // origin is in front.
    const hostile = activeDiscoveredSurfaces(
      [
        {
          origin,
          method: 'GET',
          path: '/ok',
          params: [{ name: 'a\u0000b', in: 'query', value: '1' }],
        },
        {
          origin,
          method: 'GET',
          path: '/fine',
          params: [{ name: 'q', in: 'query', value: 'a\u0000' }],
        },
        {
          origin: 'https://other.example.test',
          method: 'GET',
          path: `/${'a'.repeat(1990)}`,
          params: [],
        },
        { origin, method: 'GET', path: `/1/${'\u4e2d'.repeat(1996)}`, params: [] },
      ],
      origin
    );
    expect(hostile.invalid).toBe(3);
    expect(hostile.drafts.map((entry) => entry.draft.location)).toEqual(['/fine']);
    expect(hostile.drafts[0]?.draft.params).toEqual([{ name: 'q', in: 'query', tags: [] }]);
  });

  it('plans an assessment in a fixed order, whatever order the caller names', () => {
    const base = { workflow_id: WORKFLOW, acknowledged: true };
    const full = redteamAssessmentPlan(
      redteamAssessmentInputSchema.parse({
        ...base,
        stages: ['templates', 'crawl', 'active'],
        accept_discovered: true,
        principal_id: SURFACE,
      })
    );
    expect(full.stages).toEqual(['crawl', 'active', 'templates']);
    expect(full.first).toEqual({
      stage: 'crawl',
      payload: {
        workflow_id: WORKFLOW,
        acknowledged: true,
        principal_id: SURFACE,
        depth: 3,
        max_requests: 1000,
        pipeline: {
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
        },
      },
    });
    // The first job's payload, with the requester the platform adds, is what that lane's job
    // schema reads. A job without a requester is not a job.
    const requested_by = { account_id: SURFACE };
    expect(redteamCrawlJobSchema.safeParse({ ...full.first.payload, requested_by }).success).toBe(
      true
    );
    expect(redteamCrawlJobSchema.safeParse(full.first.payload).success).toBe(false);
    const testing = redteamAssessmentPlan(
      redteamAssessmentInputSchema.parse({ ...base, stages: ['templates', 'active'] })
    );
    expect(testing.first.stage).toBe('active');
    expect(
      redteamActiveJobSchema.safeParse({ ...testing.first.payload, requested_by }).success
    ).toBe(true);
    expect(redteamActiveJobSchema.safeParse(testing.first.payload).success).toBe(false);
    expect((testing.first.payload.pipeline as { steps: { stage: string }[] }).steps).toEqual([
      expect.objectContaining({ stage: 'templates' }),
    ]);
    for (const bad of [
      { stages: [] },
      { stages: ['crawl', 'crawl'] },
      { stages: ['report'] },
      { profiles: ['default-logins'] },
      { acknowledged: false },
      { active_max_requests: 2001 },
    ])
      expect(redteamAssessmentInputSchema.safeParse({ ...base, ...bad }).success).toBe(false);
    // A pipeline is a job detail. The public lane inputs do not take one.
    expect(
      redteamCrawlInputSchema.safeParse({
        ...base,
        pipeline: { accept_discovered: true, steps: [] },
      }).success
    ).toBe(false);
  });

  it('bounds crawl and template runs and ties sign-in templates to the write opt-in', () => {
    const base = { workflow_id: WORKFLOW, acknowledged: true };
    expect(redteamCrawlInputSchema.parse(base)).toMatchObject({ depth: 3, max_requests: 1000 });
    expect(redteamTemplatesInputSchema.parse(base)).toMatchObject({
      profiles: ['exposures', 'misconfiguration'],
      include_mutating: false,
      max_requests: 3000,
    });
    for (const bad of [{ depth: 0 }, { depth: 6 }, { max_requests: 5001 }, { acknowledged: false }])
      expect(redteamCrawlInputSchema.safeParse({ ...base, ...bad }).success).toBe(false);
    for (const bad of [
      { profiles: [] },
      { profiles: ['cves', 'cves'] },
      { profiles: ['network'] },
      { profiles: ['default-logins'] },
      { max_requests: 20_001 },
    ])
      expect(redteamTemplatesInputSchema.safeParse({ ...base, ...bad }).success).toBe(false);
    expect(
      redteamTemplatesInputSchema.safeParse({
        ...base,
        profiles: ['default-logins'],
        include_mutating: true,
      }).success
    ).toBe(true);
  });
});

describe('candidate finding text', () => {
  it('does not write a benign value that was read from the application into a finding', () => {
    const evaluation = { verdict: 'vulnerable', reason: 'Observed reason.', facts: {} } as const;
    const place = { method: 'POST', location: '/account', authenticated: true };
    // A per-session token in a parameter whose name says so.
    const token = '0f9d2c41b7a84e6c9d3e5f1a2b4c6d8e';
    const guarded = only(
      activeCases('sqli', { name: 'csrf_token', in: 'form' }, token, sequence()),
      'sqli-error',
      'single-quote'
    );
    const hidden = activeFinding(guarded, evaluation, place);
    expect(hidden.reproduction).not.toContain(token);
    expect(hidden.reproduction).toContain('set the parameter to "<observed value>\'"');
    expect(hidden.reproduction).toContain('is written as <observed value>');
    // An ordinary-looking value that the page kept in a hidden or password field.
    const step = only(
      activeCases('sqli', { name: 'step', in: 'form' }, '4411', sequence()),
      'sqli-boolean',
      'string'
    );
    const flagged = activeFinding(step, evaluation, { ...place, base_sensitive: true });
    expect(flagged.reproduction).not.toContain('4411');
    expect(flagged.reproduction).toContain("<observed value>' AND '");
    // The same value from a visible field or an operator's example tag is shown, as before.
    const shown = activeFinding(step, evaluation, place);
    expect(shown.reproduction).toContain("\"4411' AND '");
    expect(shown.reproduction).not.toContain('<observed value>');
  });

  it('states the proof, the limits and a valid finding draft for every technique', () => {
    for (const name of REDTEAM_ACTIVE_CLASSES) {
      for (const testCase of activeCases(
        name,
        name === 'exposure' ? null : POINT,
        '7',
        sequence()
      )) {
        const finding = activeFinding(
          testCase,
          { verdict: 'vulnerable', reason: 'Observed reason.', facts: { status: 200 } },
          { method: 'GET', location: '/api/accounts', authenticated: false }
        );
        expect(redteamFindingInputSchema.safeParse(finding).success).toBe(true);
        expect(finding.reproduction).toContain('panoptes-active-v1');
        expect(finding.reproduction).toContain(testCase.technique);
        expect(finding.reproduction).toContain('Sent without credentials.');
        expect(finding.reproduction).toContain('status=200');
        expect(/^[\x20-\x7e\n]*$/.test(finding.reproduction)).toBe(true);
        expect(finding.title).toContain('GET /api/accounts');
      }
    }
  });

  it('keeps a very long parameter name inside the stored limits', () => {
    const point = { name: 'n'.repeat(200), in: 'query' } as const;
    const testCase = activeCases('sqli', point, 'x'.repeat(200), sequence())[0]!;
    const finding = activeFinding(
      testCase,
      { verdict: 'vulnerable', reason: 'r', facts: {} },
      { method: 'GET', location: `/${'p'.repeat(1990)}`, authenticated: true }
    );
    expect(finding.title.length).toBeLessThanOrEqual(500);
    expect(redteamFindingInputSchema.safeParse(finding).success).toBe(true);
    expect(finding.reproduction).toContain('Sent with the selected test principal.');
  });
});

describe('discovery from responses', () => {
  const page = 'http://127.0.0.1:4000/index';
  const html = `
    <html><body>
      <a href="/api/invoices?status=open&amp;page=2">Invoices</a>
      <a href='/files?name=welcome.txt'>File</a>
      <a href="https://other.example.test/x?y=1">elsewhere</a>
      <a href="javascript:alert(1)">no</a>
      <a href="#top">top</a>
      <a href="//127.0.0.1:4000/go?next=/home">go</a>
      <form action="/search" method="get"><input name="q" value="ledger"><input type="submit" name="go"></form>
      <form method=POST action="/api/feedback?source=index">
        <textarea name="message"></textarea><select name="rating"></select>
        <input type="file" name="upload"><input type="hidden" name="csrf" value="abc">
      </form>
      <a href="/admin/purge">purge</a>
    </body></html>`;

  it('collects same-origin links and forms with the values the page uses', () => {
    const found = discoverActiveLinks(html, page);
    expect(found).toEqual([
      {
        method: 'GET',
        path: '/api/invoices',
        params: [
          { name: 'status', in: 'query', value: 'open' },
          { name: 'page', in: 'query', value: '2' },
        ],
      },
      {
        method: 'GET',
        path: '/files',
        params: [{ name: 'name', in: 'query', value: 'welcome.txt' }],
      },
      { method: 'GET', path: '/go', params: [{ name: 'next', in: 'query', value: '/home' }] },
      { method: 'GET', path: '/search', params: [{ name: 'q', in: 'query', value: 'ledger' }] },
      {
        method: 'POST',
        path: '/api/feedback',
        params: [
          { name: 'source', in: 'query', value: 'index' },
          { name: 'message', in: 'form', value: '' },
          { name: 'rating', in: 'form', value: '' },
          { name: 'csrf', in: 'form', value: 'abc', sensitive: true },
        ],
      },
      { method: 'GET', path: '/admin/purge', params: [] },
    ]);
  });

  it('is bounded and tolerates hostile markup', () => {
    expect(discoverActiveLinks(html, page, 2)).toHaveLength(2);
    expect(discoverActiveLinks(html, 'not a url')).toEqual([]);
    const hostile = `${'<a href="'.repeat(5000)}${'<'.repeat(100_000)}<a href=/ok>`;
    const started = Date.now();
    expect(discoverActiveLinks(hostile, page).map((entry) => entry.path)).toEqual(['/ok']);
    expect(discoverActiveLinks('<a href="/never-closed'.repeat(20_000), page)).toEqual([]);
    expect(Date.now() - started).toBeLessThan(2000);
    expect(
      discoverActiveLinks(`<a href="/x?${'a=1&'.repeat(100)}">x</a>`, page)[0]?.params
    ).toHaveLength(20);
  });

  it('turns a discovery into a reviewable surface and matches it to a template', () => {
    const [first] = discoverActiveLinks(html, page);
    const draft = activeDiscoveredSurface(first!);
    expect(redteamSurfaceInputSchema.safeParse(draft).success).toBe(true);
    expect(draft.params[0]).toEqual({ name: 'status', in: 'query', tags: ['example:open'] });
    expect(draft.source).toBe('active-discovery');
    expect(matchActiveLocation('/api/ledger/{id}', '/api/ledger/42')).toEqual(
      new Map([['id', '42']])
    );
    expect(matchActiveLocation('https://example.test/files/{name}?x=1', '/files/a%20b')).toEqual(
      new Map([['name', 'a b']])
    );
    expect(matchActiveLocation('/api/ledger/{id}', '/api/ledger/42/lines')).toBeNull();
    expect(matchActiveLocation('/api/ledger/{id}', '/api/other/42')).toBeNull();
    expect(matchActiveLocation('/api/ledger/{id}', '/api/ledger/')).toBeNull();
    expect(matchActiveLocation('/api/ledger/{id}', '/api/ledger/%E0%A4%A')).toBeNull();
  });
});
