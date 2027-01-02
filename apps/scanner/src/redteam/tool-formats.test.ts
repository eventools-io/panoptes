import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  MAX_MATCH_URLS,
  TEMPLATE_PROFILE_DIRECTORIES,
  katanaArgs,
  katanaConfig,
  nucleiActiveArgs,
  originScopePattern,
  parseKatanaOutput,
  parseNucleiActiveOutput,
} from './tool-formats.js';

const line = (value: unknown): string => JSON.stringify(value);
const digest = (value: string): string => createHash('sha256').update(value).digest('hex');

describe('katana arguments', () => {
  const args = katanaArgs({
    listFile: '/scratch/seeds.txt',
    configFile: '/scratch/katana.yaml',
    origins: ['https://app.example.test', 'http://127.0.0.1:43121'],
    depth: 3,
    maxPages: 300,
    durationSeconds: 600,
    rate: 5,
  });

  it('crawls through the proxy inside an anchored scope per origin', () => {
    expect(args.slice(0, 4)).toEqual([
      '-list',
      '/scratch/seeds.txt',
      '-config',
      '/scratch/katana.yaml',
    ]);
    // The proxy credential is in the private config file, never on the argument list.
    expect(args).not.toContain('-proxy');
    expect(args.join(' ')).not.toContain('panoptes:');
    expect(katanaConfig('http://panoptes:token-_.~@127.0.0.1:4000')).toBe(
      'proxy: "http://panoptes:token-_.~@127.0.0.1:4000"\n'
    );
    for (const foreign of ['http://panoptes:t@proxy.example.test:4000', 'https://127.0.0.1:1'])
      expect(() => katanaConfig(foreign)).toThrow(
        'the crawl proxy must be the loopback proxy of this run'
      );
    const scopes = args.filter((_value, index) => args[index - 1] === '-cs');
    expect(scopes).toEqual([
      '^https://app\\.example\\.test(:443)?(/|$)',
      '^http://127\\.0\\.0\\.1:43121(/|$)',
    ]);
    const pattern = new RegExp(scopes[1]!);
    expect(pattern.test('http://127.0.0.1:43121/a')).toBe(true);
    expect(pattern.test('http://127.0.0.1:43122/a')).toBe(false);
    expect(pattern.test('http://127.0.0.1:43121.example.test/a')).toBe(false);
    expect(new RegExp(scopes[0]!).test('https://app.example.test.evil.invalid/')).toBe(false);
    expect(
      new RegExp(originScopePattern('http://example.test')).test('http://example.test:80/')
    ).toBe(true);
  });

  it('never fills forms, drives a browser or validates secrets', () => {
    for (const forbidden of [
      '-aff',
      '-automatic-form-fill',
      '-hl',
      '-headless',
      '-hh',
      '-kb-validate-secrets',
    ])
      expect(args).not.toContain(forbidden);
    for (const required of ['-fx', '-duc', '-silent', '-j', '-or', '-ob'])
      expect(args).toContain(required);
    expect(args[args.indexOf('-rl') + 1]).toBe('5');
    expect(args[args.indexOf('-d') + 1]).toBe('3');
    expect(args[args.indexOf('-ct') + 1]).toBe('600s');
  });
});

describe('katana output', () => {
  const output = [
    line({
      timestamp: '2027-01-01T19:02:52-07:00',
      request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/' },
      response: {
        status_code: 200,
        forms: [
          {
            method: 'GET',
            action: 'http://127.0.0.1:60663/search',
            enctype: 'application/x-www-form-urlencoded',
            parameters: ['q', 'lang'],
          },
          {
            method: 'POST',
            action: 'http://127.0.0.1:60663/login',
            parameters: ['username', 'password', 7, ''],
          },
          { method: 'DIALOG', action: 'http://127.0.0.1:60663/x', parameters: [] },
        ],
      },
    }),
    line({
      request: {
        method: 'GET',
        endpoint: 'http://user:pw@127.0.0.1:60663/products?id=1&sort=asc#top',
        tag: 'a',
        attribute: 'href',
      },
      response: { status_code: 200 },
    }),
    line({ request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/static/app.js' } }),
    line({ request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/static/app.js?v=3' } }),
    line({
      request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/deep' },
      error: 'max depth reached',
    }),
    line({ request: { method: 'GET', endpoint: 'javascript:alert(1)' } }),
    line({ request: { method: 'POST', endpoint: 'http://127.0.0.1:60663/submitted' } }),
    line({
      request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/gone' },
      response: { status_code: 404 },
    }),
    'not json at all',
    '{"request": {"endpoint": ',
    '',
  ].join('\n');

  it('keeps endpoints and forms, drops credentials, fragments and static files', () => {
    const parsed = parseKatanaOutput(output);
    expect(parsed.lines).toBe(10);
    expect(parsed.malformed).toBe(2);
    expect(parsed.truncated).toBe(false);
    expect(parsed.items).toEqual([
      { method: 'GET', origin: 'http://127.0.0.1:60663', path: '/', params: [] },
      {
        method: 'GET',
        origin: 'http://127.0.0.1:60663',
        path: '/search',
        params: [
          { name: 'q', in: 'query', value: '' },
          { name: 'lang', in: 'query', value: '' },
        ],
      },
      {
        method: 'POST',
        origin: 'http://127.0.0.1:60663',
        path: '/login',
        params: [
          { name: 'username', in: 'form', value: '' },
          { name: 'password', in: 'form', value: '' },
        ],
      },
      {
        method: 'GET',
        origin: 'http://127.0.0.1:60663',
        path: '/products',
        params: [
          { name: 'id', in: 'query', value: '1' },
          { name: 'sort', in: 'query', value: 'asc' },
        ],
      },
      {
        method: 'GET',
        origin: 'http://127.0.0.1:60663',
        path: '/static/app.js',
        params: [{ name: 'v', in: 'query', value: '3' }],
      },
      { method: 'GET', origin: 'http://127.0.0.1:60663', path: '/deep', params: [] },
    ]);
    expect(JSON.stringify(parsed.items)).not.toContain('pw');
  });

  it('keeps a long path whole, because a cut path is another endpoint', () => {
    const long = `/${'p'.repeat(2000)}`;
    const longer = `/${'q'.repeat(6000)}`;
    const parsed = parseKatanaOutput(
      [
        line({ request: { method: 'GET', endpoint: `http://127.0.0.1:60663${long}?page=2` } }),
        line({
          request: { method: 'GET', endpoint: 'http://127.0.0.1:60663/' },
          response: {
            forms: [
              { method: 'POST', action: `http://127.0.0.1:60663${longer}`, parameters: ['a'] },
            ],
          },
        }),
        // A long query does not cost the endpoint its path or its first parameters.
        line({
          request: {
            method: 'GET',
            endpoint: `http://127.0.0.1:60663/search?q=1&filler=${'f'.repeat(5000)}&sort=asc`,
          },
        }),
      ].join('\n')
    );
    expect(long).toHaveLength(2001);
    expect(parsed.items.map((entry) => [entry.method, entry.path.length])).toEqual([
      ['GET', 2001],
      ['GET', 1],
      ['POST', 6001],
      ['GET', 7],
    ]);
    expect(parsed.items[0]?.path).toBe(long);
    expect(parsed.items[2]?.path).toBe(longer);
    expect(parsed.items[3]?.params).toEqual([
      { name: 'q', in: 'query', value: '1' },
      { name: 'filler', in: 'query', value: 'f'.repeat(200) },
      { name: 'sort', in: 'query', value: 'asc' },
    ]);
  });

  it('is bounded and survives hostile output', () => {
    const many = Array.from({ length: 50 }, (_value, index) =>
      line({ request: { method: 'GET', endpoint: `http://127.0.0.1:1/p${index}` } })
    ).join('\n');
    const parsed = parseKatanaOutput(many, 10);
    expect(parsed.items).toHaveLength(10);
    expect(parsed.truncated).toBe(true);
    expect(parseKatanaOutput('').items).toEqual([]);
    expect(parseKatanaOutput(`{"request":{"endpoint":"${'a'.repeat(1_100_000)}"}}`).malformed).toBe(
      1
    );
    expect(parseKatanaOutput('[]\n42\n"text"\nnull').items).toEqual([]);
  });
});

describe('nuclei arguments', () => {
  const base = {
    listFile: '/scratch/targets.txt',
    templatesRoot: '/opt/desk/rules/nuclei-templates/',
    proxyFile: '/scratch/proxy.txt',
    rate: 7,
    includeIntrusive: false,
    dast: false,
  };

  it('runs only HTTP templates from the snapshot through the proxy file', () => {
    const args = nucleiActiveArgs({ ...base, directories: ['http/exposures', 'http/cves/2026'] });
    expect(args.slice(0, 4)).toEqual([
      '-l',
      '/scratch/targets.txt',
      '-ud',
      '/opt/desk/rules/nuclei-templates',
    ]);
    const templates = args.filter((_value, index) => args[index - 1] === '-t');
    expect(templates).toEqual([
      '/opt/desk/rules/nuclei-templates/http/exposures',
      '/opt/desk/rules/nuclei-templates/http/cves/2026',
    ]);
    expect(args[args.indexOf('-pt') + 1]).toBe('http');
    expect(args[args.indexOf('-proxy') + 1]).toBe('/scratch/proxy.txt');
    expect(args[args.indexOf('-etags') + 1]).toBe('dos,bruteforce,local,txt-service,intrusive');
    expect(args[args.indexOf('-rl') + 1]).toBe('7');
    for (const required of ['-ni', '-duc', '-no-stdin', '-j', '-silent', '-or', '-ot'])
      expect(args).toContain(required);
    // No flag may leave the proxy, drive a browser, run code templates or fetch templates.
    for (const forbidden of [
      '-lna',
      '-headless',
      '-code',
      '-as',
      '-pd',
      '-fr',
      '-dast',
      '-iserver',
    ])
      expect(args).not.toContain(forbidden);
  });

  it('includes intrusive templates only on request and fuzzes only in a run of its own', () => {
    const intrusive = nucleiActiveArgs({
      ...base,
      directories: ['http/default-logins'],
      includeIntrusive: true,
    });
    expect(intrusive[intrusive.indexOf('-etags') + 1]).toBe('dos,bruteforce,local,txt-service');
    const dast = nucleiActiveArgs({ ...base, directories: ['dast'], dast: true });
    expect(dast).toContain('-dast');
    expect(dast.filter((_value, index) => dast[index - 1] === '-t')).toEqual([
      '/opt/desk/rules/nuclei-templates/dast',
    ]);
    for (const mixed of [
      { directories: ['dast', 'http/cves'], dast: true },
      { directories: ['dast/vulnerabilities'], dast: false },
      { directories: ['http/cves'], dast: true },
    ])
      expect(() => nucleiActiveArgs({ ...base, ...mixed })).toThrow(
        'fuzzing templates run on their own'
      );
    expect(() => nucleiActiveArgs({ ...base, directories: [] })).toThrow(
      'a template run needs at least one template directory'
    );
  });

  it('excludes the tags of forbidden check classes and ignores a malformed tag', () => {
    const args = nucleiActiveArgs({
      ...base,
      directories: ['dast'],
      dast: true,
      forbiddenTags: ['sqli', 'lfi', 'Bad Tag,evil', 'xss'],
    });
    expect(args[args.indexOf('-etags') + 1]).toBe(
      'dos,bruteforce,local,txt-service,intrusive,sqli,lfi,xss'
    );
  });

  it('refuses a template directory outside the bundled profiles', () => {
    for (const directory of [
      '../outside',
      'http/cves/../../../etc',
      '/etc/nuclei',
      'http/fuzzing',
      'network',
      'http/cves/ 2026',
      'http//cves',
      'code',
      '',
    ])
      expect(() => nucleiActiveArgs({ ...base, directories: [directory] }), directory).toThrow(
        'a template directory is outside the bundled profiles'
      );
    expect(Object.values(TEMPLATE_PROFILE_DIRECTORIES).every((dir) => !dir.includes('..'))).toBe(
      true
    );
  });
});

describe('nuclei output', () => {
  const output = [
    line({
      'template-id': 'git-config',
      info: {
        name: 'Git Configuration - Detect',
        author: ['pdteam'],
        tags: ['config', 'git', 'exposure'],
        severity: 'medium',
        description: 'Git configuration was detected.',
        remediation: 'Block access to the .git directory.',
      },
      type: 'http',
      host: '127.0.0.1',
      url: 'http://127.0.0.1:60663',
      'matched-at': 'http://user:secret@127.0.0.1:60663/.git/config?token=abc#x',
      'extracted-results': ['[core]'],
      'curl-command': "curl -H 'Authorization: Bearer abc' http://127.0.0.1:60663/.git/config",
      'matcher-status': true,
    }),
    line({
      'template-id': 'lab-reflected-marker',
      info: { name: 'Lab reflected query marker', tags: 'dast,lab', severity: 'MEDIUM' },
      'matcher-name': 'reflected',
      'matched-at': 'http://127.0.0.1:60663/reflect?q=hellopanoptesmarker7391',
      'matcher-status': true,
      is_fuzzing_result: true,
      fuzzing_parameter: 'q',
    }),
    line({
      'template-id': 'git-config',
      info: { name: 'Git Configuration - Detect', severity: 'medium' },
      'matched-at': 'http://127.0.0.1:60663/.git/config',
    }),
    line({
      'template-id': 'tech detect/odd id',
      info: { name: 'Tech', severity: 'unheard-of' },
      host: 'http://127.0.0.1:60663',
    }),
    line({
      'template-id': 'negative',
      info: { name: 'No', severity: 'high' },
      'matched-at': 'http://127.0.0.1:1/',
      'matcher-status': false,
    }),
    line({ 'template-id': 'no-url', info: { name: 'No', severity: 'high' } }),
    line({ info: { name: 'No id', severity: 'high' }, 'matched-at': 'http://127.0.0.1:1/' }),
    '[WRN] a log line that is not JSON',
  ].join('\n');

  it('keeps one bounded match per template, path and parameter without secrets', () => {
    const parsed = parseNucleiActiveOutput(output);
    expect(parsed.malformed).toBe(1);
    expect(parsed.items).toEqual([
      {
        template_id: 'git-config',
        name: 'Git Configuration - Detect',
        severity: 'medium',
        tags: ['config', 'git', 'exposure'],
        matcher: null,
        origin: 'http://127.0.0.1:60663',
        path: '/.git/config',
        path_sha256: digest('http://127.0.0.1:60663/.git/config'),
        // The first line named a query and the third did not: two requests, one match.
        url_sha256: [
          digest('http://127.0.0.1:60663/.git/config?token=abc'),
          digest('http://127.0.0.1:60663/.git/config'),
        ],
        description: 'Git configuration was detected.',
        remediation: 'Block access to the .git directory.',
        parameter: null,
        position: null,
        // The curl command of this line names no method, and nothing else of it is read.
        method: null,
      },
      {
        template_id: 'lab-reflected-marker',
        name: 'Lab reflected query marker',
        severity: 'medium',
        tags: ['dast', 'lab'],
        matcher: 'reflected',
        origin: 'http://127.0.0.1:60663',
        path: '/reflect',
        path_sha256: digest('http://127.0.0.1:60663/reflect'),
        url_sha256: [digest('http://127.0.0.1:60663/reflect?q=hellopanoptesmarker7391')],
        description: null,
        remediation: null,
        parameter: 'q',
        position: null,
        method: null,
      },
      {
        template_id: 'tech_detect_odd_id',
        name: 'Tech',
        severity: 'info',
        tags: [],
        matcher: null,
        origin: 'http://127.0.0.1:60663',
        path: '/',
        path_sha256: digest('http://127.0.0.1:60663/'),
        url_sha256: [digest('http://127.0.0.1:60663/')],
        description: null,
        remediation: null,
        parameter: null,
        position: null,
        method: null,
      },
    ]);
    const stored = JSON.stringify(parsed.items);
    for (const secret of ['secret', 'token=abc', 'Bearer', 'panoptesmarker', '[core]'])
      expect(stored).not.toContain(secret);
  });

  it('is bounded', () => {
    const many = Array.from({ length: 30 }, (_value, index) =>
      line({
        'template-id': `t-${index}`,
        info: { name: 'x'.repeat(1000), severity: 'low', description: 'd'.repeat(10_000) },
        'matched-at': 'http://127.0.0.1:1/',
      })
    ).join('\n');
    const parsed = parseNucleiActiveOutput(many, 5);
    expect(parsed.items).toHaveLength(5);
    expect(parsed.truncated).toBe(true);
    expect(parsed.items[0]?.name.length).toBe(300);
    expect(parsed.items[0]?.description?.length).toBe(4000);
  });

  it('reads where the fuzzed input is and the method of the request, and nothing else of the command', () => {
    const match = (extra: Record<string, unknown>): string =>
      line({
        'template-id': 'reflection',
        info: { name: 'Reflected value', severity: 'medium' },
        'matched-at': 'http://127.0.0.1:60663/search?q=1',
        ...extra,
      });
    // The fields as nuclei 3.11.1 writes them for a fuzzing match and for any other match.
    const fuzzing = {
      is_fuzzing_result: true,
      fuzzing_parameter: 'q',
      fuzzing_position: 'query',
      fuzzing_method: 'GET',
      'curl-command':
        "curl -X 'GET' -d '' -H 'Cookie: session=synthetic-secret' 'http://127.0.0.1:60663/search?q=1'",
    };
    const parsed = parseNucleiActiveOutput(
      [
        match(fuzzing),
        // The same name in another place is another input; so is the same input by another method.
        match({ ...fuzzing, fuzzing_position: 'body' }),
        match({ ...fuzzing, fuzzing_method: 'post' }),
        // A match of all parameters at once names none of them.
        match({ ...fuzzing, fuzzing_parameter: undefined }),
        // Not a fuzzing match: the method is the first argument of the curl command.
        match({
          'curl-command':
            "curl -X 'POST' -d 'a=1' -H 'Authorization: Bearer abc' 'http://x.example.test/'",
        }),
        // Values that are not a known place or a method token are not read as one.
        match({
          fuzzing_parameter: 'x',
          fuzzing_position: 'fragment',
          fuzzing_method: 'GET /admin',
        }),
        match({ fuzzing_parameter: 'y', fuzzing_position: 7, fuzzing_method: 'G'.repeat(11) }),
        match({
          fuzzing_parameter: 'z',
          'curl-command': "curl -X 'GET /admin HTTP/1.1' 'http://x.example.test/'",
        }),
        match({
          fuzzing_parameter: 'w',
          'curl-command': "curl -H 'X: 1' -X 'DELETE' 'http://x.example.test/'",
        }),
      ].join('\n')
    );
    expect(parsed.items.map((item) => [item.parameter, item.position, item.method])).toEqual([
      ['q', 'query', 'GET'],
      ['q', 'body', 'GET'],
      ['q', 'query', 'POST'],
      [null, 'query', 'GET'],
      [null, null, 'POST'],
      ['x', null, null],
      ['y', null, null],
      ['z', null, null],
      ['w', null, null],
    ]);
    const stored = JSON.stringify(parsed.items);
    for (const secret of ['synthetic-secret', 'Bearer', 'Cookie', 'a=1', 'curl'])
      expect(stored).not.toContain(secret);
  });

  it('identifies the request of a match by digests of the whole URL, a bounded number of them', () => {
    const fuzzed = (payload: string): string =>
      line({
        'template-id': 'reflection',
        info: { name: 'Reflected value', severity: 'medium' },
        'matched-at': `https://app.example.test/search/${'s'.repeat(2500)}?q=${payload}`,
        fuzzing_parameter: 'q',
      });
    const parsed = parseNucleiActiveOutput(
      [...Array.from({ length: 12 }, (_value, index) => fuzzed(`p${index}`)), fuzzed('p0')].join(
        '\n'
      )
    );
    expect(parsed.items).toHaveLength(1);
    const match = parsed.items[0]!;
    const target = `https://app.example.test/search/${'s'.repeat(2500)}`;
    // The stored path is cut; the digests cover the path as it was requested.
    expect(match.path).toHaveLength(2000);
    expect(match.path_sha256).toBe(digest(target));
    expect(match.url_sha256).toEqual(
      Array.from({ length: MAX_MATCH_URLS }, (_value, index) => digest(`${target}?q=p${index}`))
    );
    // Credentials and the fragment are not part of a request target; the default port is not either.
    const [plain] = parseNucleiActiveOutput(
      line({
        'template-id': 'x',
        info: { name: 'X', severity: 'low' },
        'matched-at': 'https://user:pw@App.Example.Test:443/a?b=1#c',
      })
    ).items;
    expect(plain?.url_sha256).toEqual([digest('https://app.example.test/a?b=1')]);
    expect(plain?.path_sha256).toBe(digest('https://app.example.test/a'));
  });
});
