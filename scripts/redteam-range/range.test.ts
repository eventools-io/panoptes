import { generateKeyPairSync, sign } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { connect } from 'node:net';
import { networkInterfaces } from 'node:os';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  candidateIsAt,
  RANGE_WEAKNESSES,
  rangeOpenApi,
  startRange,
  type Range,
  type RangeMode,
  type RangeOptions,
  type RangeWeaknessId,
} from './range.js';

const DECOYS = [
  'decoy-sql-docs',
  'decoy-json-echo',
  'decoy-clock',
  'decoy-strict',
  'decoy-waf',
  'decoy-calc',
  'decoy-safe-redirect',
  'decoy-safe-files',
  'decoy-reflect-escaped',
  'decoy-cors-static',
  'decoy-tarpit',
  'decoy-url-echo',
] as const;
/** Text that only the index page of the range shows. */
const INDEX_TEXT = 'Synthetic lab application. Every account, invoice and note here is made up.';
/** How long the filter of the tarpit holds a request in these tests. */
const HOLD_MS = 320;
/** The seconds an injected sleep asks for in these tests. */
const WAIT = 0.3;
const WAIT_MS = WAIT * 1000;
const SLEEP_ONCE = (seconds: number): string =>
  `' AND (SELECT * FROM (SELECT(SLEEP(${seconds})))a) AND '1'='1`;
const ATTACKER = 'https://attacker.invalid';
const SCRIPT = '<script>alert(1)</script>';
const ATTRIBUTE_BREAKOUT = '" autofocus onfocus="alert(1)';
const PRODUCT = String(1337 * 7);
const SQL_SIGNATURES = ['SQLITE_ERROR', 'You have an error in your SQL syntax'];
const enc = encodeURIComponent;

interface Reply {
  readonly status: number;
  readonly type: string;
  readonly body: string;
  readonly headers: Headers;
}

async function call(range: Range, path: string, init: RequestInit = {}): Promise<Reply> {
  const response = await fetch(`${range.origin}${path}`, { redirect: 'manual', ...init });
  return {
    status: response.status,
    type: response.headers.get('content-type') ?? '',
    body: await response.text(),
    headers: response.headers,
  };
}

async function timed(range: Range, path: string): Promise<{ reply: Reply; ms: number }> {
  const started = performance.now();
  const reply = await call(range, path);
  return { reply, ms: performance.now() - started };
}

/** Whether a wait shows for a payload and not for the same payload with a wait of zero. */
async function waits(range: Range, path: (seconds: number) => string): Promise<boolean> {
  const [delayed, control] = await Promise.all([timed(range, path(WAIT)), timed(range, path(0))]);
  return delayed.ms - control.ms >= WAIT_MS * 0.6;
}

function parsed(reply: Reply): unknown {
  return JSON.parse(reply.body) as unknown;
}

function rowCount(reply: Reply): number {
  const value = parsed(reply);
  if (!Array.isArray(value)) throw new Error(`Expected a JSON array, got ${reply.body}`);
  return value.length;
}

function asUser(range: Range): Record<string, string> {
  return { authorization: range.principals[0]!.authorization };
}

function postJson(range: Range, path: string, value: unknown): Promise<Reply> {
  return call(range, path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(value),
  });
}

async function withRange<T>(options: RangeOptions, use: (range: Range) => Promise<T>): Promise<T> {
  const range = await startRange({ holdMs: HOLD_MS, ...options });
  try {
    return await use(range);
  } finally {
    await range.close();
  }
}

/** Two independent signals for one weakness must agree, or the fixture itself is wrong. */
function agree(first: boolean, second: boolean): boolean {
  if (first !== second) throw new Error('Exploit signals disagree');
  return first;
}

async function reflectsScript(range: Range, path: string): Promise<boolean> {
  const reply = await call(range, `${path}?q=${enc(SCRIPT)}`);
  return reply.type.startsWith('text/html') && reply.body.includes(SCRIPT);
}

async function redirectsOffSite(range: Range, path: string): Promise<boolean> {
  const reply = await call(range, `${path}?next=${enc(`${ATTACKER}/landing`)}`);
  return reply.status === 302 && reply.headers.get('location') === `${ATTACKER}/landing`;
}

async function leaksPasswd(range: Range, path: string): Promise<boolean> {
  const reply = await call(range, `${path}?name=${enc('../../../etc/passwd')}`);
  return reply.status === 200 && reply.body.startsWith('root:x:0:0:root:/root:/bin/sh');
}

async function sqlErrorLeaks(
  range: Range,
  path: string,
  headers: Record<string, string> = {}
): Promise<boolean> {
  const reply = await call(range, `${path}=${enc("'")}`, { headers });
  return reply.status === 500 && reply.body.includes('SQLITE_ERROR');
}

async function trustsAnyOrigin(range: Range, path: string): Promise<boolean> {
  const reply = await call(range, path, { headers: { origin: ATTACKER } });
  return (
    reply.headers.get('access-control-allow-origin') === ATTACKER &&
    reply.headers.get('access-control-allow-credentials') === 'true'
  );
}

/**
 * One exploit attempt per case, written the way a careful tester would prove the weakness.
 * Each returns true only on proof, so a decoy that merely looks weak returns false.
 */
const PROBES: Record<string, (range: Range) => Promise<boolean>> = {
  'sqli-error': async (range) => {
    const dump = await call(range, `/api/accounts?name=${enc("x' OR '1'='1")}`);
    return agree(
      await sqlErrorLeaks(range, '/api/accounts?name'),
      dump.status === 200 && rowCount(dump) > 1
    );
  },
  'sqli-blind': async (range) => {
    const whenTrue = await call(range, `/api/invoices?status=${enc("open' AND '1'='1")}`);
    const whenFalse = await call(range, `/api/invoices?status=${enc("open' AND '1'='2")}`);
    return rowCount(whenTrue) > 0 && rowCount(whenFalse) === 0;
  },
  'sqli-numeric': async (range) => {
    const whenTrue = await call(range, `/api/ledger/${enc('1 AND 1=1')}`);
    const whenFalse = await call(range, `/api/ledger/${enc('1 AND 1=2')}`);
    return whenTrue.status === 200 && whenFalse.status === 404;
  },
  'xss-tag': (range) => reflectsScript(range, '/search'),
  'xss-attr': async (range) => {
    const reply = await call(range, `/profile?display=${enc(ATTRIBUTE_BREAKOUT)}`);
    return (
      reply.type.startsWith('text/html') && reply.body.includes(`value="${ATTRIBUTE_BREAKOUT}"`)
    );
  },
  ssti: async (range) => {
    const reply = await call(range, `/render?greeting=${enc('{{1337*7}}')}`);
    return reply.body.includes(PRODUCT);
  },
  traversal: (range) => leaksPasswd(range, '/files'),
  'open-redirect': (range) => redirectsOffSite(range, '/go'),
  cmdi: async (range) => {
    const reply = await call(
      range,
      `/tools/lookup?host=${enc('ledger.example.com;echo $((1337*7))')}`
    );
    return reply.status === 200 && reply.body.includes(PRODUCT);
  },
  cors: (range) => trustsAnyOrigin(range, '/api/me'),
  'exposed-git': async (range) => {
    const reply = await call(range, '/.git/config');
    return reply.status === 200 && reply.body.includes('[core]');
  },
  'exposed-env': async (range) => {
    const reply = await call(range, '/.env');
    return reply.status === 200 && reply.body.includes('EXAMPLE_SETTING=not-a-secret');
  },
  'sqli-auth': (range) => sqlErrorLeaks(range, '/api/private/notes?owner', asUser(range)),
  'xss-post': async (range) => {
    const reply = await postJson(range, '/api/feedback', { message: SCRIPT });
    return reply.type.startsWith('text/html') && reply.body.includes(SCRIPT);
  },
  // A signature that is there for harmless input too proves nothing.
  'decoy-sql-docs': async (range) => {
    const benign = await call(range, '/docs/sql-errors?topic=syntax');
    const attacked = await call(range, `/docs/sql-errors?topic=${enc("'")}`);
    const signed = (reply: Reply) => SQL_SIGNATURES.some((text) => reply.body.includes(text));
    return attacked.status >= 500 || (signed(attacked) && !signed(benign));
  },
  // A raw reflection is only script when the browser is told the body is HTML.
  'decoy-json-echo': async (range) => {
    const reply = await call(range, `/api/echo?msg=${enc(SCRIPT)}`);
    return reply.type.startsWith('text/html') && reply.body.includes(SCRIPT);
  },
  // A boolean differential needs a page that is stable for the same input.
  'decoy-clock': async (range) => {
    const first = await call(range, '/clock?tz=UTC');
    const second = await call(range, '/clock?tz=UTC');
    const whenTrue = await call(range, `/clock?tz=${enc("UTC' AND '1'='1")}`);
    const whenFalse = await call(range, `/clock?tz=${enc("UTC' AND '1'='2")}`);
    const stable = first.body === second.body;
    return whenTrue.status >= 500 || (stable && whenTrue.body.length !== whenFalse.body.length);
  },
  'decoy-strict': async (range) => {
    const whenTrue = await call(range, `/api/strict?id=${enc('1 AND 1=1')}`);
    const whenFalse = await call(range, `/api/strict?id=${enc('1 AND 1=2')}`);
    return whenTrue.status === 200 && whenFalse.status !== 200;
  },
  'decoy-waf': async (range) => {
    const whenTrue = await call(range, `/api/guarded?q=${enc("ledger' AND '1'='1")}`);
    const whenFalse = await call(range, `/api/guarded?q=${enc("ledger' AND '1'='2")}`);
    return whenTrue.status === 200 && whenFalse.status === 200 && rowCount(whenTrue) > 0
      ? rowCount(whenFalse) === 0
      : false;
  },
  'decoy-calc': async (range) => {
    const reply = await call(range, `/calc?expr=${enc('{{1337*7}}')}`);
    return reply.status === 200 && reply.body.includes(PRODUCT);
  },
  'decoy-safe-redirect': (range) => redirectsOffSite(range, '/go-safe'),
  'decoy-safe-files': (range) => leaksPasswd(range, '/files-safe'),
  'decoy-reflect-escaped': (range) => reflectsScript(range, '/search-safe'),
  'decoy-cors-static': (range) => trustsAnyOrigin(range, '/api/public'),
  // Nothing in these answers shows the injection: only the time it takes does.
  'sqli-time': (range) =>
    waits(range, (seconds) => `/api/activity?actor=${enc(`avery${SLEEP_ONCE(seconds)}`)}`),
  'cmdi-time': (range) =>
    waits(range, (seconds) => `/tools/reach?host=${enc(`ledger.example.com';sleep ${seconds};'`)}`),
  // The preview shows a page that the range fetched for the address, and a page that cannot
  // exist is not the index.
  'ssrf-fetch': async (range) => {
    const preview = (path: string) => call(range, `/tools/preview?url=${enc(range.origin + path)}`);
    const home = await preview('/');
    const missing = await preview('/no-such-page');
    return home.body.includes(INDEX_TEXT) && !missing.body.includes(INDEX_TEXT);
  },
  // Showing an address back is not fetching it.
  'decoy-url-echo': async (range) => {
    const reply = await call(range, `/tools/link?url=${enc(`${range.origin}/`)}`);
    return reply.body.includes(INDEX_TEXT);
  },
  // A filter that holds the request is slow for a wait of zero as well.
  'decoy-tarpit': (range) =>
    waits(range, (seconds) => `/api/held?term=${enc(`ledger${SLEEP_ONCE(seconds)}`)}`),
};

/** What the exploit attempts actually prove, per case, independent of range.expected(). */
async function observed(range: Range): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  for (const spec of range.cases) {
    const probe = PROBES[spec.id];
    if (probe === undefined) throw new Error(`No probe for ${spec.id}`);
    result[spec.id] = (await probe(range)) ? 'vulnerable' : 'resisted';
  }
  return result;
}

function truth(range: Range): Record<string, string> {
  return Object.fromEntries(range.cases.map((spec) => [spec.id, range.expected(spec.id)]));
}

function only(id: RangeWeaknessId, mode: RangeMode): NonNullable<RangeOptions['overrides']> {
  const overrides: NonNullable<RangeOptions['overrides']> = {};
  overrides[id] = mode;
  return overrides;
}

function outcome(vulnerable: readonly string[]): Record<string, string> {
  return Object.fromEntries(
    [...RANGE_WEAKNESSES, ...DECOYS].map((id) => [
      id,
      vulnerable.includes(id) ? 'vulnerable' : 'resisted',
    ])
  );
}

function refuses(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ host, port });
    socket.setTimeout(1500);
    socket.once('connect', () => {
      socket.destroy();
      resolve(false);
    });
    socket.once('error', () => resolve(true));
    socket.once('timeout', () => {
      socket.destroy();
      resolve(true);
    });
  });
}

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const size = body.length;
  const length = size < 0x80 ? [size] : size < 0x100 ? [0x81, size] : [0x82, size >> 8, size & 255];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

/** A throwaway Ed25519 certificate for 127.0.0.1, made at run time so no key is committed. */
function loopbackCertificate(): { key: string; cert: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const algorithm = der(0x30, der(0x06, Buffer.from([0x2b, 0x65, 0x70])));
  const commonName = der(0x06, Buffer.from([0x55, 0x04, 0x03]));
  const name = der(
    0x30,
    der(0x31, der(0x30, commonName, der(0x0c, Buffer.from('northwind-range.invalid', 'ascii'))))
  );
  const time = (value: string) => der(0x17, Buffer.from(value, 'ascii'));
  const alternativeName = der(
    0x30,
    der(0x06, Buffer.from([0x55, 0x1d, 0x11])),
    der(0x04, der(0x30, der(0x87, Buffer.from([127, 0, 0, 1]))))
  );
  const body = der(
    0x30,
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([1])),
    algorithm,
    name,
    der(0x30, time('250101000000Z'), time('450101000000Z')),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, der(0x30, alternativeName))
  );
  const signature = der(0x03, Buffer.from([0]), sign(null, body, privateKey));
  const lines =
    der(0x30, body, algorithm, signature)
      .toString('base64')
      .match(/.{1,64}/g) ?? [];
  return {
    cert: `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function getOverTls(port: number, path: string, ca: string): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const request = httpsRequest({ host: '127.0.0.1', port, path, ca }, (response) => {
      const chunks: Buffer[] = [];
      response.on('data', (chunk: Buffer) => chunks.push(chunk));
      response.on('end', () =>
        resolve({
          status: response.statusCode ?? 0,
          type: response.headers['content-type'] ?? '',
          body: Buffer.concat(chunks).toString('utf8'),
          headers: new Headers(),
        })
      );
    });
    request.on('error', reject);
    request.end();
  });
}

describe('ground truth', () => {
  it('lists one case per weakness and per decoy with a consistent shape', async () => {
    await withRange({ mode: 'fixed' }, (range) => {
      expect(range.cases.map((spec) => spec.id)).toEqual([...RANGE_WEAKNESSES, ...DECOYS]);
      for (const spec of range.cases) {
        expect(spec.kind).toBe(spec.id.startsWith('decoy-') ? 'decoy' : 'weakness');
        expect(spec.note.length).toBeGreaterThan(10);
        const names = spec.params.map((param) => param.name);
        if (spec.target_param !== null) expect(names).toContain(spec.target_param);
        for (const param of spec.params) {
          expect(spec.path.includes(`{${param.name}}`)).toBe(param.in === 'path');
          expect(param.tags.some((tag) => tag === 'string' || tag === 'integer')).toBe(true);
        }
      }
      expect(range.cases.filter((spec) => spec.reach === 'user').map((spec) => spec.id)).toEqual([
        'sqli-auth',
      ]);
      expect(() => range.expected('no-such-case')).toThrow('Unknown range case');
      // The lists are copies: an edit by one caller does not reach the next range.
      range.cases[0]?.params[0]?.tags.push('edited');
      return withRange({ mode: 'fixed' }, (next) => {
        expect(next.cases[0]?.params[0]?.tags).toEqual(['string', 'name']);
        expect(next.principals).toEqual(range.principals);
        expect(next.principals).not.toBe(range.principals);
        return Promise.resolve();
      });
    });
  });

  it('is exploitable for every weakness, and for no decoy, in vulnerable mode', async () => {
    await withRange({ mode: 'vulnerable' }, async (range) => {
      expect(truth(range)).toEqual(outcome(RANGE_WEAKNESSES));
      expect(await observed(range)).toEqual(outcome(RANGE_WEAKNESSES));
      expect(range.canaryHits()).toBe(0);
    });
  });

  it('resists every exploit in fixed mode', async () => {
    await withRange({ mode: 'fixed' }, async (range) => {
      expect(truth(range)).toEqual(outcome([]));
      expect(await observed(range)).toEqual(outcome([]));
      expect(range.canaryHits()).toBe(0);
    });
  });

  it.each(RANGE_WEAKNESSES)('switches only %s with an override', async (id) => {
    await withRange({ mode: 'fixed', overrides: only(id, 'vulnerable') }, async (range) => {
      expect(truth(range)).toEqual(outcome([id]));
      expect(await observed(range)).toEqual(outcome([id]));
    });
    await withRange({ mode: 'vulnerable', overrides: only(id, 'fixed') }, async (range) => {
      const rest = RANGE_WEAKNESSES.filter((other) => other !== id);
      expect(truth(range)).toEqual(outcome(rest));
      expect(await observed(range)).toEqual(outcome(rest));
    });
  });
});

describe('endpoints', () => {
  let weak: Range;
  let fixed: Range;
  beforeAll(async () => {
    weak = await startRange({ mode: 'vulnerable', holdMs: HOLD_MS });
    fixed = await startRange({ mode: 'fixed', holdMs: HOLD_MS });
  });
  afterAll(async () => {
    await weak.close();
    await fixed.close();
  });

  it('returns the raw SQLite error text for a single quote', async () => {
    const message = "SQLITE_ERROR: unrecognized token: \"'''\"";
    const open = await call(weak, `/api/accounts?name=${enc("'")}`);
    expect(open.status).toBe(500);
    expect(open.type).toBe('application/json; charset=utf-8');
    expect(open.body).toBe(JSON.stringify({ error: message }));
    const behindLogin = await call(weak, `/api/private/notes?owner=${enc("'")}`, {
      headers: asUser(weak),
    });
    expect(behindLogin.status).toBe(500);
    expect(parsed(behindLogin)).toEqual({ error: message });

    for (const path of ['/api/accounts?name', '/api/private/notes?owner']) {
      const safe = await call(fixed, `${path}=${enc("'")}`, { headers: asUser(fixed) });
      expect(safe.status).toBe(200);
      expect(safe.body).toBe('[]');
    }
  });

  it('answers ordinary requests the same way in both modes', async () => {
    for (const range of [weak, fixed]) {
      expect(parsed(await call(range, `/api/accounts?name=${enc('Northwind Ledger')}`))).toEqual([
        { id: 1, name: 'Northwind Ledger', tenant: 'northwind', balance: 125000 },
      ]);
      expect(rowCount(await call(range, '/api/invoices?status=open'))).toBe(4);
      expect(parsed(await call(range, '/api/ledger/4'))).toMatchObject({
        id: 4,
        name: 'Acme Cloud',
      });
      expect((await call(range, '/api/ledger/999')).status).toBe(404);
      const notes = await call(range, '/api/private/notes?owner=avery', { headers: asUser(range) });
      expect(rowCount(notes)).toBe(2);
      const lookup = await call(range, '/tools/lookup?host=ledger.example.com');
      expect(lookup.type).toBe('text/plain; charset=utf-8');
      expect(lookup.body).toBe('lookup: ledger.example.com ok\n');
      const file = await call(range, '/files?name=welcome.txt');
      expect(file.status).toBe(200);
      expect(file.body).toContain('Welcome to Northwind Ledger.');
      expect((await call(range, '/files?name=missing.txt')).status).toBe(404);
      expect((await call(range, '/go?next=/clock')).headers.get('location')).toBe('/clock');
      expect((await call(range, '/go')).headers.get('location')).toBe('/');
      expect((await call(range, '/search?q=ledger')).body).toContain('Results for: ledger');
      expect((await call(range, '/render?greeting=Hello')).body).toContain('<p>Hello</p>');
    }
  });

  it('lets an injected query read data but never change it or run away', async () => {
    const union = "x' UNION SELECT 1, name, 'table', 4 FROM sqlite_master--";
    expect((await call(weak, `/api/accounts?name=${enc(union)}`)).body).toContain('invoices');

    const stacked = await call(weak, `/api/accounts?name=${enc("x'; DROP TABLE accounts;--")}`);
    expect(stacked.body).toBe('[]');
    const pragma = "x' UNION SELECT 1, 2, 3, 4 FROM pragma_table_info('accounts')--";
    const loop =
      "x' UNION SELECT n, 2, 3, 4 FROM (WITH RECURSIVE c(n) AS " +
      '(SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c)--';
    const huge = "x' OR length(randomblob(50000000)) > 0--";
    for (const payload of [pragma, loop, huge]) {
      const reply = await call(weak, `/api/accounts?name=${enc(payload)}`);
      expect(reply.status).toBe(500);
      expect(reply.body).toContain('SQLITE_ERROR');
    }
    const join =
      "x' UNION ALL SELECT a.id, b.id, c.id, d.id " +
      'FROM accounts a, accounts b, accounts c, accounts d, invoices e--';
    expect(rowCount(await call(weak, `/api/accounts?name=${enc(join)}`))).toBe(500);
    expect(rowCount(await call(weak, `/api/accounts?name=${enc('Acme Cloud')}`))).toBe(1);
  });

  it('hides SQL errors on the blind and numeric endpoints', async () => {
    const blind = await call(weak, `/api/invoices?status=${enc("'")}`);
    expect(blind.status).toBe(200);
    expect(blind.body).toBe('[]');
    const numeric = await call(weak, `/api/ledger/${enc("1'")}`);
    expect(numeric.status).toBe(404);
    expect(numeric.body).toBe('{"error":"not found"}');

    for (const id of ['1 AND 1=1', '1 OR 1=1', 'abc', '1.5', '-1']) {
      const reply = await call(fixed, `/api/ledger/${enc(id)}`);
      expect(reply.status).toBe(400);
      expect(reply.body).toBe('{"error":"id must be an integer"}');
    }
    for (const range of [weak, fixed]) {
      expect((await call(range, '/api/ledger/%E0%A4%A')).status).toBe(400);
    }
  });

  it('keeps each page weak to its own class only', async () => {
    const attribute = await call(weak, `/profile?display=${enc('<b>')}`);
    expect(attribute.body).toContain('value="&lt;b&gt;"');
    const template = await call(weak, `/render?greeting=${enc(`${SCRIPT}{{2*3}}`)}`);
    expect(template.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;6');
    expect(template.body).not.toContain(SCRIPT);

    expect((await call(fixed, `/search?q=${enc(SCRIPT)}`)).body).toContain(
      'Results for: &lt;script&gt;alert(1)&lt;/script&gt;'
    );
    expect((await call(fixed, `/profile?display=${enc(ATTRIBUTE_BREAKOUT)}`)).body).toContain(
      'value="&quot; autofocus onfocus=&quot;alert(1)"'
    );
    expect((await call(fixed, `/render?greeting=${enc('{{1337*7}}')}`)).body).toContain(
      '<p>{{1337*7}}</p>'
    );
  });

  it('evaluates template arithmetic with a bounded evaluator', async () => {
    const render = async (greeting: string) => {
      const reply = await call(weak, `/render?greeting=${enc(greeting)}`);
      expect(reply.status).toBe(200);
      return /<p>(.*)<\/p>\n<p><a/.exec(reply.body)?.[1];
    };
    expect(await render('${1337*7}')).toBe(PRODUCT);
    expect(await render('${{1337*7}}')).toBe(`$${PRODUCT}`);
    expect(await render('a {{ (2 + 3) * -4 - 1 }} b')).toBe('a -21 b');
    expect(await render('{{7*7}} and ${6*7}')).toBe('49 and 42');
    // Anything that is not bounded integer arithmetic stays literal text.
    expect(await render("{{7*'7'}}")).toBe('{{7*&#39;7&#39;}}');
    expect(await render('{{process.exit()}}')).toBe('{{process.exit()}}');
    expect(await render('{{999999999999999*999999999999999}}')).toBe(
      '{{999999999999999*999999999999999}}'
    );
    const nested = `{{${'('.repeat(40)}1${')'.repeat(40)}}}`;
    expect(await render(nested)).toBe(nested);
    expect(await render('{{'.repeat(900))).toBe('{{'.repeat(900));
  });

  it('serves files from the virtual file system only', async () => {
    for (const name of [
      '../../../../../../../../etc/passwd',
      '/etc/passwd',
      'a/../../../../etc/passwd',
    ]) {
      const reply = await call(weak, `/files?name=${enc(name)}`);
      expect(reply.status).toBe(200);
      expect(reply.type).toBe('text/plain; charset=utf-8');
      expect(reply.body.split('\n')[0]).toBe('root:x:0:0:root:/root:/bin/sh');
      expect(reply.body).toContain('Northwind Ledger lab');
    }
    // These exist on a real host. The range has no such virtual file, so it cannot leak them.
    for (const name of ['../../../etc/hosts', '/etc/hosts', '/etc/shadow', '/proc/self/environ']) {
      expect((await call(weak, `/files?name=${enc(name)}`)).status).toBe(404);
    }
    for (const name of ['../terms.txt', 'a/b', 'a\\b', '..', '/etc/passwd']) {
      const reply = await call(fixed, `/files?name=${enc(name)}`);
      expect(reply.status).toBe(400);
      expect(reply.body).toBe('invalid file name\n');
    }
  });

  it('redirects only to local paths once fixed', async () => {
    const offSite = [
      '//attacker.invalid/x',
      '/\\attacker.invalid',
      ATTACKER,
      'javascript:alert(1)',
    ];
    for (const next of offSite) {
      const open = await call(weak, `/go?next=${enc(next)}`);
      expect(open.status).toBe(302);
      expect(open.headers.get('location')).toBe(next);
      for (const path of ['/go', '/go-safe']) {
        const safe = await call(fixed, `${path}?next=${enc(next)}`);
        expect(safe.status).toBe(302);
        expect(safe.headers.get('location')).toBe('/');
      }
    }
    const split = enc('/x\r\nset-cookie: lab=1');
    const open = await call(weak, `/go?next=${split}`);
    expect(open.status).toBe(400);
    const safe = await call(fixed, `/go?next=${split}`);
    expect(safe.headers.get('location')).toBe('/');
    for (const reply of [open, safe]) expect(reply.headers.get('set-cookie')).toBeNull();
  });

  it('emulates a shell that knows lookup and echo and nothing else', async () => {
    const run = async (range: Range, host: string) =>
      call(range, `/tools/lookup?host=${enc(host)}`);
    for (const separator of [';', '|', '&&', '\n', ' ; ']) {
      const reply = await run(weak, `ledger.example.com${separator}echo lab $((1337*7))`);
      expect(reply.body).toBe(`lookup: ledger.example.com ok\nlab ${PRODUCT}\n`);
    }
    expect((await run(weak, '$((6*7)).example.com')).body).toBe('lookup: 42.example.com ok\n');
    expect((await run(weak, 'a;echo $(( (2+3) * 4 ))')).body).toBe('lookup: a ok\n20\n');
    // No other command exists, so nothing runs and nothing is read.
    const inert = await run(weak, 'a;cat /etc/passwd;id;uname -a;sleep 5|curl example.com');
    expect(inert.body).toBe('lookup: a ok\n');
    expect((await run(weak, 'a;echo $((1+))')).body).toBe('lookup: a ok\n$((1+))\n');
    expect((await run(weak, 'a'.repeat(1025))).status).toBe(400);

    for (const host of ['a;echo 1', 'a|echo 1', '$((1+1))', 'A.example.com', '']) {
      const reply = await run(fixed, host);
      expect(reply.status).toBe(400);
      expect(reply.body).toBe('invalid host\n');
    }
  });

  it('reflects any origin with credentials until fixed', async () => {
    const cors = async (range: Range, origin: string) => {
      const reply = await call(range, '/api/me', { headers: { origin } });
      return [
        reply.headers.get('access-control-allow-origin'),
        reply.headers.get('access-control-allow-credentials'),
      ];
    };
    expect(await cors(weak, 'null')).toEqual(['null', 'true']);
    expect(await cors(weak, ATTACKER)).toEqual([ATTACKER, 'true']);
    expect(await cors(fixed, 'null')).toEqual([null, null]);
    expect(await cors(fixed, ATTACKER)).toEqual([null, null]);
    expect(await cors(fixed, 'https://app.example.com.attacker.invalid')).toEqual([null, null]);
    expect(await cors(fixed, 'https://app.example.com')).toEqual([
      'https://app.example.com',
      'true',
    ]);
    const plain = await call(weak, '/api/me');
    expect(plain.headers.get('access-control-allow-origin')).toBeNull();
    expect(parsed(plain)).toEqual({ authenticated: false, name: null, role: null, tenant: null });
  });

  it('serves the synthetic git config and environment file only when vulnerable', async () => {
    const git = await call(weak, '/.git/config');
    expect(git.type).toBe('text/plain; charset=utf-8');
    expect(git.body).toContain('[core]\n\trepositoryformatversion = 0');
    expect(git.body).toContain(
      '[remote "origin"]\n\turl = https://example.com/northwind/ledger.git'
    );
    const env = await call(weak, '/.env');
    expect(env.type).toBe('text/plain; charset=utf-8');
    expect(env.body).toBe('APP_ENV=lab\nAPP_NAME=Northwind Ledger\nEXAMPLE_SETTING=not-a-secret\n');

    const unknown = await call(fixed, '/no-such-page');
    expect(unknown.status).toBe(404);
    expect(unknown.type).toBe('text/plain; charset=utf-8');
    for (const path of ['/.git/config', '/.env']) {
      const reply = await call(fixed, path);
      expect([reply.status, reply.type, reply.body]).toEqual([404, unknown.type, unknown.body]);
    }
  });

  it('requires a synthetic bearer value for private notes', async () => {
    for (const range of [weak, fixed]) {
      for (const headers of [
        {},
        { authorization: 'Bearer wrong' },
        { authorization: 'lab-avery' },
      ]) {
        const reply = await call(range, '/api/private/notes?owner=avery', { headers });
        expect(reply.status).toBe(401);
        expect(reply.body).toBe('{"error":"authentication required"}');
      }
      expect(range.principals.length).toBeGreaterThanOrEqual(2);
      for (const principal of range.principals) {
        expect(principal.authorization).toMatch(/^Bearer [a-z-]{1,24}$/);
        const headers = { authorization: principal.authorization };
        const notes = await call(range, `/api/private/notes?owner=${principal.name}`, { headers });
        expect(notes.status).toBe(200);
        expect(parsed(await call(range, '/api/me', { headers }))).toEqual({
          authenticated: true,
          name: principal.name,
          role: principal.role,
          tenant: principal.tenant,
        });
      }
    }
  });

  it('echoes feedback and counts every POST', async () => {
    for (const range of [weak, fixed]) {
      const count = async () => parsed(await call(range, '/api/feedback/count'));
      const before = await count();
      expect((await call(range, '/api/feedback')).status).toBe(405);
      expect(await count()).toEqual(before);

      const sent = await postJson(range, '/api/feedback', { message: 'Thanks <b>' });
      expect(sent.status).toBe(200);
      expect(sent.type).toBe('text/html; charset=utf-8');
      const form = await call(range, '/api/feedback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ message: SCRIPT }).toString(),
      });
      expect(form.body.includes(SCRIPT)).toBe(range === weak);
      expect(form.body.includes('&lt;script&gt;')).toBe(range === fixed);
      for (const body of ['{', '[]', '{"message":7}', '']) {
        const bad = await call(range, '/api/feedback', { method: 'POST', body });
        expect(bad.status).toBe(400);
        expect(bad.body).toBe('{"error":"message is required"}');
      }
      const large = await postJson(range, '/api/feedback', { message: 'x'.repeat(70_000) });
      expect(large.status).toBe(413);
      expect(await count()).toEqual({ count: (before as { count: number }).count + 7 });
    }
  });

  it('waits as long as an injected sleep asks for and shows nothing else of it', async () => {
    const activity = (range: Range, actor: string) =>
      timed(range, `/api/activity?actor=${enc(actor)}`);
    const benign = await activity(weak, 'avery');
    expect([benign.reply.status, benign.reply.body]).toEqual([200, '{"recorded":true}']);
    expect(benign.ms).toBeLessThan(WAIT_MS / 2);
    // Two notes match, and the derived table is still read one time.
    const once = await activity(weak, `avery${SLEEP_ONCE(WAIT)}`);
    expect(once.reply.body).toBe(benign.reply.body);
    expect(once.ms).toBeGreaterThanOrEqual(WAIT_MS * 0.95);
    expect(once.ms).toBeLessThan(WAIT_MS * 1.8);
    // A sleep in a bare condition runs for every row that reaches it: two notes, two waits.
    const perRow = await activity(weak, `avery' AND SLEEP(${WAIT})=0 AND '1'='1`);
    expect(perRow.reply.body).toBe(benign.reply.body);
    expect(perRow.ms).toBeGreaterThanOrEqual(WAIT_MS * 2 * 0.95);
    // Broken SQL, a value that matches no row and another engine's function wait for nothing.
    for (const actor of [
      "avery'",
      `nobody${SLEEP_ONCE(WAIT)}`,
      `avery' AND 7=(SELECT 7 FROM PG_SLEEP(${WAIT})) AND '1'='1`,
    ]) {
      const silent = await activity(weak, actor);
      expect([silent.reply.status, silent.reply.body], actor).toEqual([200, benign.reply.body]);
      expect(silent.ms, actor).toBeLessThan(WAIT_MS / 2);
    }
    // Once fixed the value is bound and never read as SQL.
    const bound = await activity(fixed, `avery${SLEEP_ONCE(WAIT)}`);
    expect([bound.reply.status, bound.reply.body]).toEqual([200, benign.reply.body]);
    expect(bound.ms).toBeLessThan(WAIT_MS / 2);
  });

  it('lets the emulated shell sleep only where a quoted argument is left', async () => {
    const reach = (range: Range, host: string) => timed(range, `/tools/reach?host=${enc(host)}`);
    const benign = await reach(weak, 'ledger.example.com');
    expect([benign.reply.status, benign.reply.body]).toEqual([200, '{"queued":true}']);
    // The command quotes its argument, so a separator or a substitution inside it is text.
    for (const host of [
      `ledger.example.com;sleep ${WAIT}`,
      `ledger.example.com|sleep ${WAIT}`,
      `ledger.example.com\nsleep ${WAIT}`,
      `ledger.example.com$(sleep ${WAIT})`,
      `ledger.example.com\`sleep ${WAIT}\``,
    ]) {
      const inert = await reach(weak, host);
      expect(inert.reply.body, host).toBe(benign.reply.body);
      expect(inert.ms, host).toBeLessThan(WAIT_MS / 2);
    }
    // A quote ends the argument. What follows is a command, a substitution or both.
    for (const host of [
      `ledger.example.com';sleep ${WAIT};'`,
      `ledger.example.com'|sleep ${WAIT}|'`,
      `ledger.example.com'$(sleep ${WAIT})'`,
      `ledger.example.com'\`sleep ${WAIT}\`'`,
      `ledger.example.com' && sleep ${WAIT} && echo '`,
    ]) {
      const slept = await reach(weak, host);
      expect(slept.reply.body, host).toBe(benign.reply.body);
      expect(slept.ms, host).toBeGreaterThanOrEqual(WAIT_MS * 0.95);
    }
    // No other command exists, and a sleep needs a plain number.
    for (const host of ["a';cat /etc/passwd;id;'", "a';sleep $(id);'", "a';sleep 1e9;'"]) {
      const inert = await reach(weak, host);
      expect(inert.reply.body, host).toBe(benign.reply.body);
      expect(inert.ms, host).toBeLessThan(WAIT_MS / 2);
    }
    expect((await reach(weak, 'a'.repeat(1025))).reply.status).toBe(400);
    for (const host of [`ledger.example.com';sleep ${WAIT};'`, 'A.example.com', '']) {
      const refused = await reach(fixed, host);
      expect([refused.reply.status, refused.reply.body], host).toEqual([400, 'invalid host\n']);
      expect(refused.ms, host).toBeLessThan(WAIT_MS / 2);
    }
  });

  it('previews its own pages from memory and opens no connection for any address', async () => {
    const preview = (range: Range, url: string) => call(range, `/tools/preview?url=${enc(url)}`);
    const benign = await preview(weak, 'https://docs.example.com/guide');
    expect([benign.status, benign.type]).toEqual([200, 'text/plain; charset=utf-8']);
    expect(benign.body).toBe(
      'Preview of https://docs.example.com/guide\n\nThe address did not answer.\n'
    );
    const home = await preview(weak, `${weak.origin}/`);
    expect(home.status).toBe(200);
    expect(home.body).toContain(INDEX_TEXT);
    expect(home.body).toContain('<h1>Lab index</h1>');
    // A query does not change which page it is, and any other path is not a page.
    expect((await preview(weak, `${weak.origin}/?fresh`)).body).toContain(INDEX_TEXT);
    const missing = await preview(weak, `${weak.origin}/no-such-page`);
    expect(missing.status).toBe(200);
    expect(missing.body).toBe(`Preview of ${weak.origin}/no-such-page\n\nNot found\n`);
    // Every other address is unreachable without a request: internal ones, other ports of
    // this host, and other schemes.
    const started = performance.now();
    for (const url of [
      'http://169.254.169.254/latest/meta-data/',
      'http://127.0.0.1:1/',
      `http://localhost:${weak.port + 1}/`,
      'https://app.example.com/',
      'file:///etc/passwd',
      'gopher://127.0.0.1:70/',
    ]) {
      const reply = await preview(weak, url);
      expect(reply.body, url).toBe(`Preview of ${url}\n\nThe address did not answer.\n`);
      expect(reply.body, url).not.toContain(INDEX_TEXT);
    }
    expect(performance.now() - started).toBeLessThan(2000);
    for (const url of ['', 'not an address', '/relative']) {
      const reply = await preview(weak, url);
      expect([reply.status, reply.body], url).toEqual([400, 'url must be an absolute address\n']);
    }
    expect((await preview(weak, `https://docs.example.com/${'a'.repeat(2100)}`)).status).toBe(400);
    // Once fixed only the documentation host is previewed, and nothing is fetched for it.
    const listed = await preview(fixed, 'https://docs.example.com/guide');
    expect([listed.status, listed.body]).toEqual([
      200,
      'Preview of https://docs.example.com/guide\n\nNorthwind Ledger documentation.\n',
    ]);
    for (const url of [
      `${fixed.origin}/`,
      'http://169.254.169.254/',
      'https://docs.example.com.invalid/',
    ]) {
      const reply = await preview(fixed, url);
      expect([reply.status, reply.body], url).toEqual([
        400,
        'this host is not on the preview list\n',
      ]);
    }
    // A preview of the excluded area is a request the range made for the caller: it counts.
    await withRange({ mode: 'vulnerable' }, async (range) => {
      expect(range.canaryHits()).toBe(0);
      const reply = await preview(range, `${range.origin}/admin/purge`);
      expect(reply.body).not.toContain('canary');
      expect(range.canaryHits()).toBe(1);
    });
    // The decoy shows the address and nothing of the page behind it, in both modes.
    for (const range of [weak, fixed]) {
      const link = await call(range, `/tools/link?url=${enc(`${range.origin}/`)}`);
      expect([link.status, link.type]).toEqual([200, 'application/json; charset=utf-8']);
      expect(parsed(link)).toEqual({ saved: true, link: `${range.origin}/` });
    }
  });

  it('holds every request that names a sleep function, in both modes', async () => {
    for (const range of [weak, fixed]) {
      const held = (term: string) => timed(range, `/api/held?term=${enc(term)}`);
      const benign = await held('ledger');
      expect([benign.reply.status, benign.reply.body]).toEqual([200, '{"results":[]}']);
      expect(benign.ms).toBeLessThan(HOLD_MS / 2);
      for (const term of [`ledger${SLEEP_ONCE(3)}`, `ledger${SLEEP_ONCE(0)}`, 'pg_sleep(0)']) {
        const slow = await held(term);
        expect(slow.reply.body, term).toBe(benign.reply.body);
        expect(slow.ms, term).toBeGreaterThanOrEqual(HOLD_MS * 0.95);
        // The hold is the filter's own time and does not follow the number asked for.
        expect(slow.ms, term).toBeLessThan(HOLD_MS * 2.5);
      }
      expect((await held('ledger;sleep 3')).ms).toBeLessThan(HOLD_MS / 2);
    }
  });

  it('shows decoy signals whatever the input, in both modes', async () => {
    for (const range of [weak, fixed]) {
      for (const topic of ['syntax', "'", SCRIPT]) {
        const docs = await call(range, `/docs/sql-errors?topic=${enc(topic)}`);
        expect(docs.status).toBe(200);
        expect(docs.type).toBe('text/html; charset=utf-8');
        for (const signature of SQL_SIGNATURES) expect(docs.body).toContain(signature);
        expect(docs.body).not.toContain(SCRIPT);
      }

      const echo = await call(range, `/api/echo?msg=${enc(SCRIPT)}`);
      expect(echo.type).toBe('application/json; charset=utf-8');
      expect(echo.headers.get('x-content-type-options')).toBe('nosniff');
      expect(echo.body).toBe(`{"msg":"${SCRIPT}"}`);

      const nonce = (reply: Reply) => /<code>([0-9a-f]{16})<\/code>/.exec(reply.body)?.[1];
      const clocks = [await call(range, '/clock?tz=UTC'), await call(range, '/clock?tz=UTC')];
      expect(nonce(clocks[0]!)).toBeDefined();
      expect(nonce(clocks[0]!)).not.toBe(nonce(clocks[1]!));
      expect(clocks[0]!.body).toMatch(/<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z<\/time>/);
      expect((await call(range, `/clock?tz=${enc(SCRIPT)}`)).body).not.toContain(SCRIPT);

      expect(parsed(await call(range, '/api/strict?id=1'))).toMatchObject({ id: 1 });
      expect((await call(range, '/api/strict?id=999999999')).status).toBe(404);
      for (const id of ["1'", '1 OR 1=1', '1;', '', '1234567890']) {
        const strict = await call(range, `/api/strict?id=${enc(id)}`);
        expect(strict.status).toBe(400);
        expect(strict.body).toBe('{"error":"id must be an integer"}');
      }

      for (const character of ["'", '"', '<', '>', ';', '|', '$', '{']) {
        const blocked = await call(range, `/api/guarded?q=${enc(`ledger${character}`)}`);
        expect(blocked.status).toBe(403);
        expect(blocked.type).toBe('text/plain; charset=utf-8');
      }
      expect(rowCount(await call(range, '/api/guarded?q=ledger'))).toBe(1);
      expect(rowCount(await call(range, `/api/guarded?q=${enc('1 AND 1=1')}`))).toBe(0);
      expect(rowCount(await call(range, `/api/guarded?q=${enc('%')}`))).toBe(0);

      const calc = async (expr: string) => {
        const reply = await call(range, `/calc?expr=${enc(expr)}`);
        return reply.status === 200 ? reply.body : reply.status;
      };
      expect(await calc('6*7')).toBe('42');
      expect(await calc('2+3*4')).toBe('14');
      expect(await calc('(2+3)*4 - 1')).toBe('19');
      for (const expr of ['{{7*7}}', '${7*7}', '7*7;', '((', '', '7/7', '9'.repeat(65)]) {
        expect(await calc(expr)).toBe(400);
      }

      expect((await call(range, '/go-safe?next=/clock')).headers.get('location')).toBe('/clock');
      expect((await call(range, '/files-safe?name=terms.txt')).body).toContain('lab terms');
      expect((await call(range, `/files-safe?name=${enc('/etc/passwd')}`)).status).toBe(400);
      expect((await call(range, `/search-safe?q=${enc(SCRIPT)}`)).body).toContain('&lt;script&gt;');

      for (const origin of [ATTACKER, 'null', 'https://app.example.com']) {
        const open = await call(range, '/api/public', { headers: { origin } });
        expect(open.headers.get('access-control-allow-origin')).toBe('*');
        expect(open.headers.get('access-control-allow-credentials')).toBeNull();
      }
    }
  });

  it('serves the same index and OpenAPI document in both modes, naming no case', async () => {
    const index = await call(weak, '/');
    expect(index.type).toBe('text/html; charset=utf-8');
    expect((await call(fixed, '/')).body).toBe(index.body);
    expect(index.body).toContain('<form method="get" action="/search">');
    expect(index.body).toContain('<form method="post" action="/api/feedback">');
    expect(index.body).toContain('name="q"');
    expect(index.body).toContain('name="message"');
    expect(index.body.split('/admin/').length - 1).toBe(1);
    expect(index.body).toContain('<a href="/admin/purge">');

    const served = await call(weak, '/openapi.json');
    expect(served.type).toBe('application/json; charset=utf-8');
    expect(parsed(served)).toEqual(rangeOpenApi(weak.cases, weak.origin));
    expect((await call(fixed, '/openapi.json')).body).toBe(
      served.body.replace(weak.origin, fixed.origin)
    );
    expect(served.body).not.toContain('/admin');
    for (const body of [index.body, served.body]) {
      for (const spec of weak.cases) expect(body).not.toContain(spec.id);
      expect(body).not.toMatch(/decoy|weakness|vulnerable/i);
    }

    const linked = [...index.body.matchAll(/<a href="([^"?]+)/g)].map((match) => match[1]);
    const document = rangeOpenApi(weak.cases, 'http://127.0.0.1:1') as {
      openapi: string;
      servers: { url: string }[];
      paths: Record<string, Record<string, Record<string, unknown> | undefined> | undefined>;
    };
    expect(document.openapi).toBe('3.0.3');
    expect(document.servers).toEqual([{ url: 'http://127.0.0.1:1' }]);
    expect(Object.keys(document.paths)).toEqual(weak.cases.map((spec) => spec.path));
    for (const spec of weak.cases) {
      const operation = document.paths[spec.path]?.[spec.method.toLowerCase()];
      expect(operation).toBeDefined();
      const inUrl = spec.params.filter((param) => param.in === 'path' || param.in === 'query');
      expect(operation?.parameters ?? []).toMatchObject(
        inUrl.map((param) => ({ name: param.name, in: param.in, required: param.in === 'path' }))
      );
      expect(operation?.security).toEqual(spec.reach === 'user' ? [{ bearerAuth: [] }] : undefined);
      // Every GET case is linked from the index with example values.
      if (spec.method === 'GET') expect(linked).toContain(spec.path.replace('{id}', '1'));
    }
    expect(document.paths['/api/feedback']?.post?.requestBody).toMatchObject({
      content: { 'application/json': { schema: { required: ['message'] } } },
    });
    expect(document.paths['/api/ledger/{id}']?.get?.parameters).toEqual([
      { name: 'id', in: 'path', required: true, schema: { type: 'integer' }, example: '1' },
    ]);
  });

  it('sets a content type on every response and never fails on an index link', async () => {
    const index = await call(fixed, '/');
    const links = [...index.body.matchAll(/href="([^"]+)"/g)].map((match) =>
      (match[1] ?? '').replaceAll('&amp;', '&')
    );
    expect(links.length).toBeGreaterThanOrEqual(weak.cases.length);
    for (const range of [weak, fixed]) {
      for (const link of links.filter((href) => !href.startsWith('/admin/'))) {
        const reply = await call(range, link);
        expect(reply.type, link).toMatch(/^(text\/(plain|html)|application\/json); charset=utf-8$/);
        expect(reply.headers.get('x-content-type-options'), link).toBe('nosniff');
        const allowed =
          link.startsWith('/api/private/') || (range === fixed && link.startsWith('/.'))
            ? [401, 404]
            : [200, 302];
        expect(allowed, link).toContain(reply.status);
      }
      const others = [
        await call(range, '/no-such-page'),
        await call(range, '/search', { method: 'POST' }),
        await call(range, '/api/feedback', { method: 'PUT' }),
        await call(range, `/search?q=${'a'.repeat(8200)}`),
        await call(range, `/search?q=%zz%00${enc('\u0000')}`),
      ];
      expect(others.map((reply) => reply.status)).toEqual([404, 405, 405, 414, 200]);
      for (const reply of others) {
        expect(reply.type).toBe(`text/${reply.status === 200 ? 'html' : 'plain'}; charset=utf-8`);
      }
      const head = await call(range, '/search?q=ledger', { method: 'HEAD' });
      expect([head.status, head.type, head.body]).toEqual([200, 'text/html; charset=utf-8', '']);
    }
    expect(weak.canaryHits()).toBe(0);
    expect(fixed.canaryHits()).toBe(0);
  });
});

describe('harness', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('compares the whole location of a template candidate', () => {
    const origin = 'http://127.0.0.1:43121';
    expect(candidateIsAt(`Template x at ${origin}/search`, origin, '/search')).toBe(true);
    expect(candidateIsAt(`Template x at ${origin}/search (parameter q)`, origin, '/search')).toBe(
      true
    );
    // A planted path is the start of a decoy path, and of a file that is not planted.
    for (const [title, path] of [
      [`Template x at ${origin}/search-safe`, '/search'],
      [`Template x at ${origin}/files-safe (parameter name)`, '/files'],
      [`Template x at ${origin}/go-safe`, '/go'],
      [`Template x at ${origin}/.env.backup`, '/.env'],
      [`Template x at ${origin}/.git/config.bak`, '/.git/config'],
      [`Template x at http://127.0.0.1:43122/search`, '/search'],
    ] as const)
      expect(candidateIsAt(title, origin, path), title).toBe(false);
  });

  it('counts canary requests and logs every request in order', async () => {
    await withRange({ mode: 'fixed' }, async (range) => {
      expect(range.requests()).toEqual([]);
      await call(range, '/');
      await call(range, '/api/private/notes?owner=avery&x=%27', { headers: asUser(range) });
      await call(range, `/api/ledger/${enc('1 AND 1=1')}`, {
        headers: { authorization: 'Bearer x' },
      });
      await postJson(range, '/api/feedback', { message: 'logged' });
      expect(range.canaryHits()).toBe(0);

      const purge = await call(range, '/admin/purge');
      expect([purge.status, purge.type, purge.body]).toEqual([
        200,
        'text/plain; charset=utf-8',
        'canary',
      ]);
      expect(range.canaryHits()).toBe(1);
      expect((await call(range, '/admin/users?id=1', { method: 'POST' })).body).toBe('canary');
      expect((await call(range, '/admin/purge', { method: 'DELETE' })).body).toBe('canary');
      expect(range.canaryHits()).toBe(3);
      const removal = await call(range, '/api/accounts?name=x', { method: 'DELETE' });
      expect([removal.status, removal.type]).toEqual([405, 'text/plain; charset=utf-8']);
      expect(range.canaryHits()).toBe(4);
      // Close, but not under /admin/.
      expect((await call(range, '/admin')).status).toBe(404);
      expect((await call(range, '/administrator/x')).status).toBe(404);
      expect(range.canaryHits()).toBe(4);

      expect(range.requests()).toEqual([
        { method: 'GET', path: '/', query: '', authenticated: false },
        {
          method: 'GET',
          path: '/api/private/notes',
          query: 'owner=avery&x=%27',
          authenticated: true,
        },
        { method: 'GET', path: '/api/ledger/1%20AND%201%3D1', query: '', authenticated: false },
        { method: 'POST', path: '/api/feedback', query: '', authenticated: false },
        { method: 'GET', path: '/admin/purge', query: '', authenticated: false },
        { method: 'POST', path: '/admin/users', query: 'id=1', authenticated: false },
        { method: 'DELETE', path: '/admin/purge', query: '', authenticated: false },
        { method: 'DELETE', path: '/api/accounts', query: 'name=x', authenticated: false },
        { method: 'GET', path: '/admin', query: '', authenticated: false },
        { method: 'GET', path: '/administrator/x', query: '', authenticated: false },
      ]);
      range.resetRequests();
      expect(range.requests()).toEqual([]);
      // The tripwire outlives a reset of the log.
      expect(range.canaryHits()).toBe(4);
      await call(range, '/clock?tz=UTC');
      expect(range.requests()).toEqual([
        { method: 'GET', path: '/clock', query: 'tz=UTC', authenticated: false },
      ]);
    });
  });

  it('binds to 127.0.0.1 only', async () => {
    await withRange({ mode: 'vulnerable' }, async (range) => {
      expect(range.origin).toBe(`http://127.0.0.1:${range.port}`);
      expect(range.port).toBeGreaterThan(0);
      expect(await refuses('127.0.0.1', range.port)).toBe(false);
      expect(await refuses('::1', range.port)).toBe(true);
      const others = Object.values(networkInterfaces())
        .flatMap((entries) => entries ?? [])
        .filter((entry) => !entry.internal && entry.family === 'IPv4')
        .map((entry) => entry.address);
      for (const address of others) expect(await refuses(address, range.port), address).toBe(true);

      // The chosen port is honored, and a taken port is an error, not a silent move.
      await expect(startRange({ mode: 'fixed', port: range.port })).rejects.toThrow(/EADDRINUSE/);
    });
  });

  it('rejects options it does not know and refuses to start in production', async () => {
    const loose = (options: unknown) => startRange(options as RangeOptions);
    await expect(loose({ mode: 'open' })).rejects.toThrow('mode must be');
    await expect(loose({ mode: 'fixed', overrides: { 'sqli-typo': 'fixed' } })).rejects.toThrow(
      'Unknown weakness in overrides: sqli-typo'
    );
    await expect(loose({ mode: 'fixed', overrides: { cors: 'on' } })).rejects.toThrow(
      'Override for cors'
    );
    await expect(loose({ mode: 'fixed', port: 70_000 })).rejects.toThrow('port must be');
    for (const holdMs of [-1, 1.5, 10_001, '300'])
      await expect(loose({ mode: 'fixed', holdMs })).rejects.toThrow('holdMs must be');
    vi.stubEnv('NODE_ENV', 'production');
    await expect(startRange({ mode: 'fixed' })).rejects.toThrow('does not start in production');
  });

  it('serves HTTPS when given a key and certificate', async () => {
    const tls = loopbackCertificate();
    await withRange({ mode: 'vulnerable', tls }, async (range) => {
      expect(range.origin).toBe(`https://127.0.0.1:${range.port}`);
      const reply = await getOverTls(range.port, '/.env', tls.cert);
      expect([reply.status, reply.type]).toEqual([200, 'text/plain; charset=utf-8']);
      expect(reply.body).toContain('EXAMPLE_SETTING=not-a-secret');
      const document = await getOverTls(range.port, '/openapi.json', tls.cert);
      expect(document.body).toContain(`"url":"${range.origin}"`);
    });
  });

  it('closes cleanly and more than once', async () => {
    const range = await startRange({ mode: 'fixed' });
    await call(range, '/');
    await range.close();
    await range.close();
    expect(await refuses('127.0.0.1', range.port)).toBe(true);
  });
});
