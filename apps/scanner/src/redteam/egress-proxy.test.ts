import { createHash, X509Certificate } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { once } from 'node:events';
import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import https from 'node:https';
import net, { type AddressInfo } from 'node:net';
import { Duplex } from 'node:stream';
import tls from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createEgressAuthority } from './egress-cert.js';
import {
  EGRESS_NO_REPLY_REASONS,
  relayableHeaderName,
  startEgressProxy,
  type EgressAdmission,
  type EgressProxy,
  type EgressProxyOptions,
  type EgressReceipt,
  type EgressRequestInfo,
} from './egress-proxy.js';

// Synthetic credential for the loopback proxy under test; it guards nothing real.
const TOKEN = 'synthetic-egress-token-0001';
const LOOPBACK: readonly LookupAddress[] = [{ address: '127.0.0.1', family: 4 }];
const SLOW = { timeout: 90_000 };

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

/** Polls an assertion with a budget sized for a heavily loaded machine. */
function eventually(assertion: () => void | Promise<void>): Promise<void> {
  return vi.waitFor(assertion, { timeout: 45_000, interval: 25 });
}

function basic(token: string, user = 'panoptes'): string {
  return `Basic ${Buffer.from(`${user}:${token}`).toString('base64')}`;
}

interface Hit {
  readonly method: string;
  readonly url: string;
  readonly headers: IncomingHttpHeaders;
  readonly rawHeaders: string[];
  readonly body: Buffer;
}

interface Upstream {
  readonly port: number;
  /** Requests received in full. */
  readonly hits: Hit[];
  /** TCP connections ever accepted, so "never contacted" can be asserted exactly. */
  readonly connections: () => number;
  readonly openSockets: () => number;
  readonly close: () => Promise<void>;
}

type Responder = (hit: Hit, res: ServerResponse) => void;

async function startUpstream(
  respond: Responder,
  identity?: { keyPem: string; certPem: string }
): Promise<Upstream> {
  const hits: Hit[] = [];
  const open = new Set<net.Socket>();
  let accepted = 0;
  const listener = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('error', () => undefined);
    req.on('end', () => {
      const hit: Hit = {
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers,
        rawHeaders: req.rawHeaders,
        body: Buffer.concat(chunks),
      };
      hits.push(hit);
      respond(hit, res);
    });
  };
  const server =
    identity === undefined
      ? http.createServer(listener)
      : https.createServer({ key: identity.keyPem, cert: identity.certPem }, listener);
  server.on('connection', (socket: net.Socket) => {
    accepted += 1;
    open.add(socket);
    socket.on('close', () => open.delete(socket));
    socket.on('error', () => undefined);
  });
  server.on('tlsClientError', () => undefined);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  let closing: Promise<void> | undefined;
  const close = (): Promise<void> => {
    closing ??= new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
    return closing;
  };
  cleanups.push(close);
  return {
    port: (server.address() as AddressInfo).port,
    hits,
    connections: () => accepted,
    openSockets: () => open.size,
    close,
  };
}

interface Harness {
  readonly proxy: EgressProxy;
  readonly receipts: EgressReceipt[];
  /** What admission was shown, as plain values. */
  readonly admitted: { href: string; method: string; intercepted: boolean }[];
  readonly controller: AbortController;
}

async function startProxy(
  overrides: Partial<Omit<EgressProxyOptions, 'admit' | 'signal'>> & {
    admit?: (info: EgressRequestInfo) => Promise<EgressAdmission> | EgressAdmission;
  } = {}
): Promise<Harness> {
  const receipts: EgressReceipt[] = [];
  const admitted: Harness['admitted'] = [];
  const controller = new AbortController();
  const { admit, ...rest } = overrides;
  const proxy = await startEgressProxy({
    token: TOKEN,
    onReceipt: (receipt) => receipts.push(receipt),
    ...rest,
    signal: controller.signal,
    admit: async (info) => {
      admitted.push({ href: info.url.href, method: info.method, intercepted: info.intercepted });
      if (admit !== undefined) return admit(info);
      return Promise.resolve({ allow: true, addresses: LOOPBACK });
    },
  });
  cleanups.push(() => proxy.close());
  return { proxy, receipts, admitted, controller };
}

interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly rawHeaders: string[];
  readonly body: string;
}

function collect(res: IncomingMessage): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    res.on('data', (chunk: Buffer) => chunks.push(chunk));
    res.on('error', reject);
    res.on('aborted', () => reject(new Error('response aborted')));
    res.on('end', () =>
      resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        rawHeaders: res.rawHeaders,
        body: Buffer.concat(chunks).toString('utf8'),
      })
    );
  });
}

interface SendInit {
  readonly method?: string;
  readonly headers?: Record<string, string | string[]>;
  readonly body?: string | Buffer;
  /** Send the body with chunked transfer encoding instead of a content-length. */
  readonly chunked?: boolean;
  /** Proxy-Authorization value; null sends none. Defaults to the valid credential. */
  readonly authorization?: string | null;
}

function hostOf(target: string): string {
  try {
    return new URL(target).host;
  } catch {
    return 'target.example.invalid';
  }
}

/** Sends one plain proxy request (absolute-form target) on a fresh connection. */
function viaProxy(proxy: EgressProxy, target: string, init: SendInit = {}): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string | string[]> = { host: hostOf(target) };
    if (init.authorization !== null) {
      headers['proxy-authorization'] = init.authorization ?? basic(TOKEN);
    }
    if (init.body !== undefined) {
      if (init.chunked === true) headers['transfer-encoding'] = 'chunked';
      else headers['content-length'] = String(Buffer.byteLength(init.body));
    }
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxy.port,
        method: init.method ?? 'GET',
        path: target,
        headers: { ...headers, ...init.headers },
        agent: false,
        setHost: false,
      },
      (res) => void collect(res).then(resolve, reject)
    );
    req.on('error', reject);
    req.end(init.body);
  });
}

interface TunnelReply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly socket: net.Socket;
}

/** Sends CONNECT and resolves with whatever the proxy answered. */
function connectTunnel(
  proxy: EgressProxy,
  authority: string,
  authorization: string | null = basic(TOKEN)
): Promise<TunnelReply> {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxy.port,
      method: 'CONNECT',
      path: authority,
      headers: {
        host: authority,
        ...(authorization === null ? {} : { 'proxy-authorization': authorization }),
      },
      agent: false,
      setHost: false,
    });
    req.on('connect', (res, socket) => {
      socket.on('error', () => undefined);
      cleanups.push(() => {
        socket.destroy();
        return Promise.resolve();
      });
      resolve({ status: res.statusCode ?? 0, headers: res.headers, socket });
    });
    req.on('error', reject);
    req.end();
  });
}

/** Opens a tunnel and completes TLS inside it, trusting only the proxy's interception CA. */
async function secureTunnel(
  proxy: EgressProxy,
  authority: string,
  servername: string | undefined
): Promise<tls.TLSSocket> {
  const tunnel = await connectTunnel(proxy, authority);
  expect(tunnel.status).toBe(200);
  const secure = tls.connect({
    socket: tunnel.socket,
    ca: proxy.caCertPem,
    // Go clients offer h2 first; the proxy must still settle on HTTP/1.1.
    ALPNProtocols: ['h2', 'http/1.1'],
    ...(servername === undefined ? { host: authority.split(':')[0] } : { servername }),
  });
  secure.on('error', () => undefined);
  await once(secure, 'secureConnect');
  return secure;
}

/** Sends one request inside an established tunnel; the tunnel closes after the reply. */
function inTunnel(
  secure: tls.TLSSocket,
  path: string,
  init: Omit<SendInit, 'authorization'> & { host: string }
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string | string[]> = { host: init.host };
    if (init.body !== undefined) headers['content-length'] = String(Buffer.byteLength(init.body));
    const req = http.request(
      {
        createConnection: () => secure,
        method: init.method ?? 'GET',
        path,
        headers: { ...headers, ...init.headers },
        setHost: false,
      },
      (res) => void collect(res).then(resolve, reject)
    );
    req.on('error', reject);
    req.end(init.body);
  });
}

function readToEnd(socket: Duplex): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    socket.on('data', (chunk: Buffer) => chunks.push(chunk));
    socket.on('error', () => undefined);
    socket.on('close', () => resolve(Buffer.concat(chunks).toString('latin1')));
  });
}

function connectError(port: number): Promise<string> {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1', () => {
      socket.destroy();
      resolve('connected');
    });
    socket.on('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'));
  });
}

describe('egress proxy: plain HTTP', SLOW, () => {
  it('forwards a GET with headers and body intact and strips hop-by-hop headers', async () => {
    const upstream = await startUpstream((_hit, res) => {
      res.writeHead(200, [
        ...['Content-Type', 'text/plain'],
        ...['X-Upstream', 'kept'],
        ...['Set-Cookie', 'a=1'],
        ...['Set-Cookie', 'b=2'],
        ...['Connection', 'x-upstream-hop, close'],
        ...['X-Upstream-Hop', 'dropped'],
        ...['Keep-Alive', 'timeout=9'],
        ...['Proxy-Authenticate', 'Basic realm="upstream"'],
        ...['X-Panoptes-Egress', 'refused'],
      ]);
      res.end('hello from upstream');
    });
    const { proxy, receipts, admitted } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/items/7?q=1&r=two`;

    const reply = await viaProxy(proxy, target, {
      headers: {
        'X-Custom': 'one',
        Authorization: 'Bearer synthetic-end-to-end',
        Cookie: 'session=synthetic',
        Connection: 'x-client-hop, keep-alive',
        'X-Client-Hop': 'dropped',
        'Proxy-Connection': 'keep-alive',
        'Keep-Alive': 'timeout=5',
        TE: 'trailers',
      },
    });

    expect(reply.status).toBe(200);
    expect(reply.body).toBe('hello from upstream');
    expect(reply.headers['content-type']).toBe('text/plain');
    expect(reply.headers['x-upstream']).toBe('kept');
    expect(reply.headers['set-cookie']).toEqual(['a=1', 'b=2']);
    expect(reply.rawHeaders).toContain('X-Upstream');
    expect(reply.headers).not.toHaveProperty('x-upstream-hop');
    expect(reply.headers).not.toHaveProperty('proxy-authenticate');
    expect(reply.headers).not.toHaveProperty('x-panoptes-egress');
    expect(reply.headers['keep-alive']).not.toBe('timeout=9');

    expect(upstream.hits).toHaveLength(1);
    const hit = upstream.hits[0]!;
    expect(hit.method).toBe('GET');
    expect(hit.url).toBe('/items/7?q=1&r=two');
    expect(hit.headers.host).toBe(`127.0.0.1:${upstream.port}`);
    expect(hit.headers['x-custom']).toBe('one');
    expect(hit.headers.authorization).toBe('Bearer synthetic-end-to-end');
    expect(hit.headers.cookie).toBe('session=synthetic');
    expect(hit.headers.connection).toBe('close');
    for (const name of ['proxy-authorization', 'x-client-hop', 'proxy-connection', 'te']) {
      expect(hit.headers, name).not.toHaveProperty(name);
    }
    expect(hit.headers).not.toHaveProperty('keep-alive');
    expect(hit.headers).not.toHaveProperty('via');
    expect(hit.headers).not.toHaveProperty('x-forwarded-for');

    expect(admitted).toEqual([{ href: target, method: 'GET', intercepted: false }]);
    expect(receipts).toHaveLength(1);
    expect(receipts[0]).toMatchObject({
      method: 'GET',
      origin: `http://127.0.0.1:${upstream.port}`,
      path: '/items/7',
      status: 200,
      outcome: 'forwarded',
      request_bytes: 0,
      response_bytes: 'hello from upstream'.length,
    });
    expect(receipts[0]).not.toHaveProperty('reason');
    expect(receipts[0]!.duration_ms).toBeGreaterThanOrEqual(0);
    expect(proxy.stats()).toEqual({ forwarded: 1, refused: 0, failed: 0 });
    expect(proxy.url).toBe(`http://panoptes:${TOKEN}@127.0.0.1:${proxy.port}`);
  });

  it('never forwards a header that names another path or method than the request line', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('ok'));
    const { proxy, admitted } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/public`;
    const reply = await viaProxy(proxy, target, {
      headers: {
        'X-Original-URL': '/admin/purge',
        'x-original-uri': '/admin/purge',
        'X-Rewrite-URL': '/admin/purge',
        'X-Override-URL': '/admin/purge',
        'X-HTTP-Method-Override': 'DELETE',
        'X-HTTP-Method': 'DELETE',
        'X-Method-Override': 'DELETE',
        // Variants: underscores, other prefixes and the forwarded family.
        X_Original_URL: '/admin/purge',
        'X-Forwarded-Uri': '/admin/purge',
        'X-Forwarded-Prefix': '/admin',
        'X-Forwarded-Method': 'DELETE',
        'X-Envoy-Original-Path': '/admin/purge',
        'X-MS-Original-URL': '/admin/purge',
        'X-Custom-Rewrite-Path': '/admin/purge',
        'Http-Method-Override': 'DELETE',
        // Headers that name another host, and the rest of the original and rewrite families.
        'X-Forwarded-Host': 'internal.example.test',
        'X-Forwarded-Server': 'internal.example.test',
        'X-Host': 'internal.example.test',
        Forwarded: 'host=internal.example.test',
        'X-Original-Host': 'internal.example.test',
        'X-Original-Request-Uri': '/admin/purge',
        'X-Invoke-Path': '/admin/purge',
        'X-Matched-Path': '/admin/purge',
        'X-Tunneled-Method': 'DELETE',
        'X-HTTP-Host-Override': 'internal.example.test',
        'X-Original-Remote-Addr': '127.0.0.1',
        'X-Rewrite-Anything': '/admin/purge',
        x_FORWARDED_host: 'internal.example.test',
        X_Original_Host: 'internal.example.test',
        'X-Kept': 'yes',
        'X-Forwarded-For': '203.0.113.9',
        // Names that only resemble the families are ordinary custom headers.
        'X-Originality': 'kept',
        'X-Hostname-Hint': 'kept',
      },
    });
    expect(reply.status).toBe(200);
    expect(admitted).toEqual([{ href: target, method: 'GET', intercepted: false }]);
    const hit = upstream.hits[0]!;
    expect(hit.method).toBe('GET');
    expect(hit.url).toBe('/public');
    expect(hit.headers['x-kept']).toBe('yes');
    // A client address hint names no other path or method, so it is left alone.
    expect(hit.headers['x-forwarded-for']).toBe('203.0.113.9');
    expect(hit.headers['x-originality']).toBe('kept');
    expect(hit.headers['x-hostname-hint']).toBe('kept');
    // The authority is the admitted one, whatever a header named.
    expect(hit.headers.host).toBe(`127.0.0.1:${upstream.port}`);
    for (const name of [
      'x-forwarded-host',
      'x-forwarded-server',
      'x-host',
      'forwarded',
      'x-original-host',
      'x-original-request-uri',
      'x-invoke-path',
      'x-matched-path',
      'x-tunneled-method',
      'x-http-host-override',
      'x-original-remote-addr',
      'x-rewrite-anything',
      'x_forwarded_host',
      'x_original_host',
      'x_original_url',
      'x-forwarded-uri',
      'x-forwarded-prefix',
      'x-forwarded-method',
      'x-envoy-original-path',
      'x-ms-original-url',
      'x-custom-rewrite-path',
      'http-method-override',
      'x-original-url',
      'x-original-uri',
      'x-rewrite-url',
      'x-override-url',
      'x-http-method-override',
      'x-http-method',
      'x-method-override',
    ])
      expect(hit.headers, name).not.toHaveProperty(name);
    await proxy.close();
    await upstream.close();
  });

  it('does not send a request that names a method override, in any encoding', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('ok'));
    const { proxy, admitted, receipts } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/items`;
    const form = 'application/x-www-form-urlencoded';
    const post = (body: string | Buffer, type?: string, extra: Record<string, string> = {}) =>
      viaProxy(proxy, target, {
        method: 'POST',
        body,
        headers: { ...(type === undefined ? {} : { 'Content-Type': type }), ...extra },
      });
    // Ordinary parameters whose names merely contain the word are sent, body intact.
    for (const body of [
      'payment_method=card&method=GET',
      '{"payment_method":"card","x_methods":1}',
    ])
      expect((await post(body, body.startsWith('{') ? 'application/json' : form)).status).toBe(200);
    expect(upstream.hits.map((hit) => hit.body.toString('utf8'))).toEqual([
      'payment_method=card&method=GET',
      '{"payment_method":"card","x_methods":1}',
    ]);
    expect(upstream.hits[0]?.headers['content-length']).toBe('30');
    const sent = upstream.hits.length;
    const admittedBefore = admitted.length;
    // Query strings.
    for (const query of [
      '?_method=DELETE',
      '?a=1&%5Fmethod=DELETE',
      '?%255Fmethod=DELETE',
      '?_METHOD=put',
      '?X-HTTP-Method-Override=DELETE',
      '?user[_method]=delete',
      '?_httpMethod=DELETE',
    ])
      expect((await viaProxy(proxy, `${target}${query}`)).status, query).toBe(403);
    // Bodies, whatever type they claim.
    const multipart = (name: string): string =>
      `--b\r\nContent-Disposition: form-data; name=${name}\r\n\r\nDELETE\r\n--b--\r\n`;
    const cases: [string | Buffer, string | undefined][] = [
      ['a=1&_method=DELETE', form],
      ['%5Fmethod=DELETE', form],
      ['a=1&%255Fmethod=DELETE', form],
      ['{"_method":"DELETE"}', 'application/json'],
      ['{"\\u005fmethod":"DELETE"}', 'application/json'],
      ['{"a":{"_method":"DELETE"}', 'application/json'],
      [multipart('"_method"'), 'multipart/form-data; boundary=b'],
      [multipart('_method'), 'multipart/form-data; boundary=b'],
      [multipart("_method*=UTF-8''x"), 'multipart/form-data; boundary=b'],
      ['_method=DELETE', 'text/plain'],
      ['_method=DELETE', undefined],
      [Buffer.from('_method=DELETE', 'utf16le'), form],
      ['_Method=DELETE', form],
      // Names that a target's parser turns into "_method", and header-style names in a form.
      ['a=1&.method=DELETE', form],
      ['a=1&%2Emethod=DELETE', form],
      [multipart('".method"'), 'multipart/form-data; boundary=b'],
      ['X-HTTP-Method=DELETE', form],
      // An overlong underscore, and a full-width one, which only the UTF-8 reading shows.
      [Buffer.from([0xc1, 0x9f, ...Buffer.from('method=DELETE')]), form],
      [Buffer.from('\uff3fmethod=DELETE', 'utf8'), form],
    ];
    for (const [body, type] of cases)
      expect((await post(body, type)).status, `${String(body)} as ${type ?? 'no type'}`).toBe(403);
    // A compressed body cannot be read here, so it is not sent either. Nor is a body in a
    // character set that would hide a name from the search.
    expect((await post('a=1', form, { 'Content-Encoding': 'gzip' })).status).toBe(400);
    for (const charset of ['ibm037', 'utf-7', 'utf-16', '"ibm500"'])
      expect((await post('a=1', `${form}; charset=${charset}`)).status, charset).toBe(400);
    expect((await post('a=1', `${form}; charset=utf-8; charset=ibm037`)).status).toBe(400);
    // The RFC 2231 forms of the parameter are not decoded, so such a body is not sent.
    for (const type of [
      `${form}; charset*=utf-8''ibm037`,
      `${form}; charset*=''utf-8`,
      `${form}; CHARSET*0="ibm"; charset*1="037"`,
      `${form}; charset *= utf-8''utf-7`,
      `${form}; charset=utf-8; charset*0*=ibm037`,
    ])
      expect((await post('a=1', type)).status, type).toBe(400);
    // Node reads the first Content-Type line only and a target may read another, so a request
    // with more than one is not sent, whatever they say.
    for (const types of [
      [form, `${form}; charset=ibm037`],
      [`${form}; charset=utf-8`, 'text/plain; charset=utf-7'],
      [form, form],
    ]) {
      const reply = await viaProxy(proxy, target, {
        method: 'POST',
        body: 'a=1',
        headers: { 'Content-Type': types },
      });
      expect(reply.status, types.join(' | ')).toBe(400);
      expect(reply.headers['x-panoptes-egress']).toBe('refused');
      expect(reply.body).toBe('Request target not accepted by the egress proxy.\n');
    }
    expect(receipts.at(-1)).toMatchObject({
      outcome: 'refused',
      reason: 'request body not accepted',
    });
    // The same holds for a request without a body.
    const bodiless = await viaProxy(proxy, target, {
      headers: { 'Content-Type': ['text/plain', 'application/json'] },
    });
    expect(bodiless.status).toBe(400);
    expect(receipts.at(-1)?.reason).toBe('request body not accepted');
    expect(upstream.hits.length).toBe(sent);
    // Admission is not even asked about such a request.
    expect(admitted.length).toBe(admittedBefore);
    // The character sets the search reads are sent as usual.
    for (const charset of ['UTF-8', 'iso-8859-1', '"utf-8"'])
      expect((await post('a=1', `${form}; charset=${charset}`)).status, charset).toBe(200);
    await proxy.close();
    await upstream.close();
  });

  it('forwards request bodies with a content-length and with chunked encoding', async () => {
    const upstream = await startUpstream((hit, res) => {
      res.writeHead(201, { 'content-type': 'application/octet-stream' });
      res.end(hit.body);
    });
    const { proxy, receipts, admitted } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/submit`;
    const body = Buffer.from('{"synthetic":"payload","n":12345}');

    const sized = await viaProxy(proxy, target, {
      method: 'POST',
      body,
      headers: { 'content-type': 'application/json', expect: '100-continue' },
    });
    const chunked = await viaProxy(proxy, target, { method: 'PUT', body, chunked: true });
    const empty = await viaProxy(proxy, target, { method: 'DELETE' });

    expect([sized.status, chunked.status, empty.status]).toEqual([201, 201, 201]);
    expect(sized.body).toBe(body.toString());
    expect(chunked.body).toBe(body.toString());
    expect(empty.body).toBe('');
    const [first, second, third] = upstream.hits;
    expect(first!.method).toBe('POST');
    expect(first!.body.equals(body)).toBe(true);
    expect(first!.headers['content-length']).toBe(String(body.length));
    expect(first!.headers['content-type']).toBe('application/json');
    expect(first!.headers).not.toHaveProperty('transfer-encoding');
    expect(first!.headers).not.toHaveProperty('expect');
    expect(second!.method).toBe('PUT');
    expect(second!.body.equals(body)).toBe(true);
    // A body is read whole before admission, so it always leaves with its exact length.
    expect(second!.headers['content-length']).toBe(String(body.length));
    expect(second!.headers).not.toHaveProperty('transfer-encoding');
    expect(third!.method).toBe('DELETE');
    expect(third!.body).toHaveLength(0);
    expect(admitted.map((entry) => entry.method)).toEqual(['POST', 'PUT', 'DELETE']);
    expect(receipts.map((receipt) => receipt.request_bytes)).toEqual([body.length, body.length, 0]);
    expect(receipts.map((receipt) => receipt.response_bytes)).toEqual([
      body.length,
      body.length,
      0,
    ]);
    expect(proxy.stats()).toEqual({ forwarded: 3, refused: 0, failed: 0 });
  });

  it('keeps body framing when the client marks the framing header hop-by-hop', async () => {
    const upstream = await startUpstream((hit, res) => res.end(`${hit.method} ${hit.url}`));
    const { proxy, admitted } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/admitted`;
    // If the proxy dropped Content-Length on request, this body would reach the target unframed
    // and be parsed there as a second request that admission never saw.
    const smuggled = `GET /never-admitted HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\n\r\n`;

    for (const method of ['DELETE', 'GET', 'POST']) {
      const reply = await viaProxy(proxy, target, {
        method,
        body: smuggled,
        headers: { connection: 'content-length, keep-alive' },
      });
      expect(reply.status).toBe(200);
      expect(reply.body).toBe(`${method} /admitted`);
    }
    const chunked = await viaProxy(proxy, target, {
      method: 'DELETE',
      body: smuggled,
      chunked: true,
      headers: { connection: 'transfer-encoding' },
    });
    expect(chunked.body).toBe('DELETE /admitted');

    await eventually(() => expect(upstream.openSockets()).toBe(0));
    expect(upstream.hits.map((hit) => hit.url)).toEqual(new Array(4).fill('/admitted'));
    for (const hit of upstream.hits) expect(hit.body.toString()).toBe(smuggled);
    expect(upstream.hits[0]!.headers['content-length']).toBe(String(smuggled.length));
    expect(upstream.hits[3]!.headers['content-length']).toBe(String(smuggled.length));
    expect(upstream.hits[3]!.headers).not.toHaveProperty('transfer-encoding');
    expect(admitted).toHaveLength(4);
  });

  it('sends upstream exactly the URL admission saw, whatever admission does with it', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('ok'));
    const { proxy, admitted } = await startProxy({
      admit: (info) => {
        // A careless admission function must not be able to retarget the request.
        info.url.pathname = '/rewritten';
        info.url.search = '?rewritten=1';
        info.url.host = 'elsewhere.example.invalid:1';
        return { allow: true, addresses: LOOPBACK };
      },
    });

    const reply = await viaProxy(
      proxy,
      `HTTP://127.0.0.1:${upstream.port}/app/./x/../../admin%2Fpanel?a=1&b=%20c#fragment`,
      { method: 'PATCH', headers: { host: 'spoofed.example.invalid' } }
    );

    expect(reply.status).toBe(200);
    // Dot segments are resolved before admission, so a path rule sees the real path.
    expect(admitted).toEqual([
      {
        href: `http://127.0.0.1:${upstream.port}/admin%2Fpanel?a=1&b=%20c`,
        method: 'PATCH',
        intercepted: false,
      },
    ]);
    expect(upstream.hits[0]!.url).toBe('/admin%2Fpanel?a=1&b=%20c');
    expect(upstream.hits[0]!.headers.host).toBe(`127.0.0.1:${upstream.port}`);
  });

  it('answers 403 and never contacts upstream when admission refuses', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('should not happen'));
    const verdicts: (() => EgressAdmission)[] = [
      () => ({ allow: false, reason: 'outside scope: secret-rule-detail' }),
      () => {
        throw new Error('admission exploded with secret-detail');
      },
      () => ({ allow: true, addresses: [] }),
      () => ({ allow: true, addresses: [{ address: 'not-an-ip', family: 4 }] }),
      // An IP-literal target is only dialled when that literal is itself pinned.
      () => ({ allow: true, addresses: [{ address: '127.0.0.9', family: 4 }] }),
      () => null as unknown as EgressAdmission,
    ];
    let call = 0;
    const { proxy, receipts, admitted } = await startProxy({
      admit: () => verdicts[call++]!(),
    });
    const target = `http://127.0.0.1:${upstream.port}/private?token=secret-query`;

    const replies: Reply[] = [];
    for (const method of ['GET', 'POST', 'GET', 'GET', 'GET', 'GET']) {
      replies.push(
        await viaProxy(proxy, target, method === 'POST' ? { method, body: 'synthetic' } : {})
      );
    }

    for (const reply of replies) {
      expect(reply.status).toBe(403);
      expect(reply.headers['x-panoptes-egress']).toBe('refused');
      expect(reply.body).toBe('Request refused by the egress policy.\n');
    }
    expect(upstream.connections()).toBe(0);
    expect(upstream.hits).toHaveLength(0);
    expect(admitted).toHaveLength(6);
    expect(receipts.map((receipt) => receipt.reason)).toEqual([
      'outside scope: secret-rule-detail',
      'admission failed',
      'admission failed',
      'admission failed',
      'admission failed',
      'admission failed',
    ]);
    for (const receipt of receipts) {
      expect(receipt).toMatchObject({
        origin: `http://127.0.0.1:${upstream.port}`,
        path: '/private',
        status: null,
        outcome: 'refused',
        response_bytes: 0,
      });
    }
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 6, failed: 0 });
  });

  it('answers 407 without the proxy token and never contacts upstream', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('should not happen'));
    const { proxy, receipts, admitted } = await startProxy();
    const target = `http://127.0.0.1:${upstream.port}/private`;
    const wrong = [
      null,
      basic('synthetic-egress-token-0002'),
      basic(`${TOKEN}x`),
      basic(TOKEN.slice(0, -1)),
      basic(TOKEN, 'someone'),
      `Bearer ${TOKEN}`,
      `Basic ${TOKEN}`,
      'Basic',
      '',
    ];

    for (const authorization of wrong) {
      const reply = await viaProxy(proxy, target, { authorization });
      expect(reply.status, String(authorization)).toBe(407);
      expect(reply.headers['proxy-authenticate']).toBe('Basic realm="panoptes"');
      expect(reply.headers['x-panoptes-egress']).toBe('refused');
    }
    expect(upstream.connections()).toBe(0);
    expect(admitted).toHaveLength(0);

    // The scheme is case-insensitive; the credential is not.
    const accepted = await viaProxy(proxy, target, {
      authorization: basic(TOKEN).replace('Basic', 'basic'),
    });
    expect(accepted.status).toBe(200);

    expect(upstream.hits).toHaveLength(1);
    expect(admitted).toHaveLength(1);
    const refused = receipts.filter((receipt) => receipt.outcome === 'refused');
    expect(refused).toHaveLength(wrong.length);
    for (const receipt of refused) {
      // Targets named by unauthenticated callers are not recorded.
      expect(receipt).toMatchObject({
        origin: '',
        path: '',
        status: null,
        reason: 'proxy authentication required',
      });
    }
    expect(proxy.stats()).toEqual({ forwarded: 1, refused: wrong.length, failed: 0 });
  });

  it('relays a redirect without following it', async () => {
    const upstream = await startUpstream((hit, res) => {
      if (hit.url === '/start') {
        res.writeHead(302, { location: '/landing', 'content-length': '0' });
        res.end();
        return;
      }
      res.end('landed');
    });
    const elsewhere = await startUpstream((_hit, res) => res.end('elsewhere'));
    const { proxy, receipts, admitted } = await startProxy();

    const relative = await viaProxy(proxy, `http://127.0.0.1:${upstream.port}/start`);
    expect(relative.status).toBe(302);
    expect(relative.headers.location).toBe('/landing');
    expect(relative.body).toBe('');
    expect(upstream.hits.map((hit) => hit.url)).toEqual(['/start']);

    const crossOrigin = await startUpstream((_hit, res) => {
      res.writeHead(307, { location: `http://127.0.0.1:${elsewhere.port}/out-of-scope` });
      res.end('moved');
    });
    const absolute = await viaProxy(proxy, `http://127.0.0.1:${crossOrigin.port}/go`, {
      method: 'POST',
      body: 'synthetic',
    });
    expect(absolute.status).toBe(307);
    expect(absolute.headers.location).toBe(`http://127.0.0.1:${elsewhere.port}/out-of-scope`);
    expect(elsewhere.connections()).toBe(0);
    expect(admitted).toHaveLength(2);
    expect(receipts.map((receipt) => [receipt.outcome, receipt.status])).toEqual([
      ['forwarded', 302],
      ['forwarded', 307],
    ]);
  });

  it('cuts off responses larger than the response cap', async () => {
    const upstream = await startUpstream((hit, res) => {
      if (hit.url === '/declared') {
        res.writeHead(200, { 'content-length': '4097' });
        res.end(Buffer.alloc(4097, 0x61));
        return;
      }
      if (hit.url === '/streamed') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write(Buffer.alloc(3000, 0x62));
        setTimeout(() => res.end(Buffer.alloc(3000, 0x63)), 50);
        return;
      }
      if (hit.url === '/head') {
        res.writeHead(200, { 'content-length': '999999' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-length': '4096' });
      res.end(Buffer.alloc(4096, 0x64));
    });
    const { proxy, receipts } = await startProxy({ maxResponseBodyBytes: 4096 });
    const base = `http://127.0.0.1:${upstream.port}`;

    const declared = await viaProxy(proxy, `${base}/declared`);
    expect(declared.status).toBe(502);
    expect(declared.headers['x-panoptes-egress']).toBe('failed');
    expect(declared.body).toBe('Upstream request failed.\n');

    // Without a declared length the response is already streaming: both sides are destroyed.
    await expect(viaProxy(proxy, `${base}/streamed`)).rejects.toThrow();

    const exact = await viaProxy(proxy, `${base}/exact`);
    expect(exact.status).toBe(200);
    expect(exact.body).toHaveLength(4096);
    // A HEAD reply carries a length but no body, so the cap does not apply to it.
    const head = await viaProxy(proxy, `${base}/head`, { method: 'HEAD' });
    expect(head.status).toBe(200);
    expect(head.headers['content-length']).toBe('999999');

    expect(receipts.map((receipt) => [receipt.outcome, receipt.status, receipt.reason])).toEqual([
      ['failed', null, 'response body too large'],
      ['failed', null, 'response body too large'],
      ['forwarded', 200, undefined],
      ['forwarded', 200, undefined],
    ]);
    expect(receipts[1]!.response_bytes).toBeLessThanOrEqual(4096);
    await eventually(() => expect(upstream.openSockets()).toBe(0));
    expect(proxy.stats()).toEqual({ forwarded: 2, refused: 0, failed: 2 });
  });

  it('answers 413 for request bodies larger than the request cap', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('stored'));
    const { proxy, receipts } = await startProxy({ maxRequestBodyBytes: 1024 });
    const target = `http://127.0.0.1:${upstream.port}/upload`;

    const declared = await viaProxy(proxy, target, { method: 'POST', body: Buffer.alloc(1025) });
    expect(declared.status).toBe(413);
    expect(declared.headers['x-panoptes-egress']).toBe('failed');
    expect(declared.body).toBe('Request body exceeds the egress proxy limit.\n');
    // A declared oversize body is rejected before any upstream socket is opened.
    expect(upstream.connections()).toBe(0);

    const streamed = await viaProxy(proxy, target, {
      method: 'POST',
      body: Buffer.alloc(4000, 0x65),
      chunked: true,
    });
    expect(streamed.status).toBe(413);
    // The upstream request was destroyed mid-body, so the target never saw a complete request.
    await eventually(() => expect(upstream.openSockets()).toBe(0));
    expect(upstream.hits).toHaveLength(0);

    // A length too large to be an exact number is still a length, never "no body".
    const absurd = await viaProxy(proxy, target, {
      method: 'POST',
      headers: { 'content-length': '9999999999999999' },
    });
    expect(absurd.status).toBe(413);
    expect(upstream.hits).toHaveLength(0);

    const exact = await viaProxy(proxy, target, { method: 'POST', body: Buffer.alloc(1024) });
    expect(exact.status).toBe(200);
    expect(upstream.hits).toHaveLength(1);
    expect(upstream.hits[0]!.body).toHaveLength(1024);

    expect(receipts.map((receipt) => [receipt.outcome, receipt.status, receipt.reason])).toEqual([
      ['failed', null, 'request body too large'],
      ['failed', null, 'request body too large'],
      ['failed', null, 'request body too large'],
      ['forwarded', 200, undefined],
    ]);
    expect(proxy.stats()).toEqual({ forwarded: 1, refused: 0, failed: 3 });
  });

  it('answers 502 when the upstream misses the deadline or cannot be reached', async () => {
    const silent = await startUpstream(() => undefined);
    const trickle = await startUpstream((_hit, res) => {
      // Keeps sending bytes, so only a total deadline (not an idle timeout) can stop it.
      res.writeHead(200, { 'content-type': 'text/plain' });
      const timer = setInterval(() => res.write('.'), 40);
      res.on('close', () => clearInterval(timer));
    });
    const gone = await startUpstream((_hit, res) => res.end('unused'));
    const { proxy, receipts } = await startProxy({ requestTimeoutMs: 400 });

    const started = Date.now();
    const timedOut = await viaProxy(proxy, `http://127.0.0.1:${silent.port}/slow?x=1`);
    expect(timedOut.status).toBe(502);
    expect(timedOut.headers['x-panoptes-egress']).toBe('failed');
    expect(timedOut.body).toBe('Upstream request failed.\n');
    expect(Date.now() - started).toBeGreaterThanOrEqual(350);
    await eventually(() => expect(silent.openSockets()).toBe(0));

    await expect(viaProxy(proxy, `http://127.0.0.1:${trickle.port}/drip`)).rejects.toThrow();
    await eventually(() => expect(trickle.openSockets()).toBe(0));

    expect(receipts.map((receipt) => [receipt.outcome, receipt.status, receipt.reason])).toEqual([
      ['failed', null, 'upstream timeout'],
      ['failed', null, 'upstream timeout'],
    ]);
    expect(receipts[0]!.path).toBe('/slow');
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 0, failed: 2 });

    // Nothing listens on the pinned address and port admission returns for this name.
    const patient = await startProxy();
    const closedPort = gone.port;
    await gone.close();
    const unreachable = await viaProxy(
      patient.proxy,
      `http://unreachable.example.invalid:${closedPort}/`
    );
    expect(unreachable.status).toBe(502);
    expect(unreachable.headers['x-panoptes-egress']).toBe('failed');
    expect(patient.receipts).toEqual([
      expect.objectContaining({
        outcome: 'failed',
        status: null,
        reason: 'upstream request failed',
      }),
    ]);
  });

  it('refuses methods, upgrades and targets it does not proxy without asking admission', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('should not happen'));
    const { proxy, receipts, admitted } = await startProxy();
    const base = `127.0.0.1:${upstream.port}`;

    const trace = await viaProxy(proxy, `http://${base}/x`, { method: 'TRACE' });
    expect(trace.status).toBe(405);
    expect(trace.headers.allow).toBe('GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
    const propfind = await viaProxy(proxy, `http://${base}/x`, { method: 'PROPFIND' });
    expect(propfind.status).toBe(405);
    const upgrade = await viaProxy(proxy, `http://${base}/socket`, {
      headers: { connection: 'Upgrade', upgrade: 'websocket' },
    });
    expect(upgrade.status).toBe(501);
    const originForm = await viaProxy(proxy, '/relative/path');
    expect(originForm.status).toBe(400);
    const httpsTarget = await viaProxy(proxy, `https://${base}/x`);
    expect(httpsTarget.status).toBe(400);
    const ftpTarget = await viaProxy(proxy, `ftp://${base}/x`);
    expect(ftpTarget.status).toBe(400);
    const asterisk = await viaProxy(proxy, '*', { method: 'OPTIONS' });
    expect(asterisk.status).toBe(400);
    const userinfo = await viaProxy(proxy, `http://user:synthetic@${base}/x?y=1`);
    expect(userinfo.status).toBe(400);

    for (const reply of [trace, propfind, upgrade, originForm, httpsTarget, userinfo]) {
      expect(reply.headers['x-panoptes-egress']).toBe('refused');
    }
    expect(admitted).toHaveLength(0);
    expect(upstream.connections()).toBe(0);
    expect(receipts.map((receipt) => [receipt.method, receipt.reason])).toEqual([
      ['TRACE', 'method not allowed'],
      ['PROPFIND', 'method not allowed'],
      ['GET', 'upgrade not supported'],
      ['GET', 'request target not accepted'],
      ['GET', 'request target not accepted'],
      ['GET', 'request target not accepted'],
      ['OPTIONS', 'request target not accepted'],
      ['GET', 'userinfo not allowed'],
    ]);
    expect(receipts.every((receipt) => receipt.outcome === 'refused')).toBe(true);
    // Userinfo never reaches a receipt.
    expect(receipts.at(-1)).toMatchObject({ origin: `http://${base}`, path: '/x' });
    expect(JSON.stringify(receipts)).not.toContain('synthetic');
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 8, failed: 0 });
  });

  it('never puts a query string in a receipt', async () => {
    const upstream = await startUpstream((hit, res) => {
      if (hit.url.startsWith('/big')) {
        res.writeHead(200, { 'content-length': '99999999' });
        res.end();
        return;
      }
      res.end('ok');
    });
    const { proxy, receipts } = await startProxy({
      admit: (info) =>
        info.url.pathname === '/denied'
          ? { allow: false, reason: 'out of scope' }
          : { allow: true, addresses: LOOPBACK },
    });
    const base = `http://127.0.0.1:${upstream.port}`;
    const query = '?api_key=QUERYSECRET&next=%2Fadmin';

    await viaProxy(proxy, `${base}/ok${query}`);
    await viaProxy(proxy, `${base}/denied${query}`);
    await viaProxy(proxy, `${base}/big${query}`);
    await viaProxy(proxy, `${base}/trace${query}`, { method: 'TRACE' });
    await viaProxy(proxy, `${base}/${'p'.repeat(5000)}${query}`);

    expect(receipts.map((receipt) => receipt.outcome)).toEqual([
      'forwarded',
      'refused',
      'failed',
      'refused',
      'forwarded',
    ]);
    expect(receipts.map((receipt) => receipt.path).slice(0, 4)).toEqual([
      '/ok',
      '/denied',
      '/big',
      '/trace',
    ]);
    // Receipt paths are bounded even when the request path is not.
    expect(receipts[4]!.path).toHaveLength(2048);
    const serialized = JSON.stringify(receipts);
    expect(serialized).not.toContain('QUERYSECRET');
    expect(serialized).not.toContain('api_key');
    expect(serialized).not.toContain('?');
    // Two digests identify the exact target instead: one of the origin and the whole path, one
    // that also covers the query. Refused and failed exchanges carry them as well.
    const digest = (value: string): string => createHash('sha256').update(value).digest('hex');
    expect(receipts.map((receipt) => [receipt.path_sha256, receipt.url_sha256])).toEqual(
      ['/ok', '/denied', '/big', '/trace', `/${'p'.repeat(5000)}`].map((path) => [
        digest(`${base}${path}`),
        digest(`${base}${path}${query}`),
      ])
    );
    await viaProxy(proxy, `${base}/ok?api_key=OTHER`);
    await viaProxy(proxy, `${base}/ok`);
    expect(receipts[5]!.path_sha256).toBe(receipts[0]!.path_sha256);
    expect(receipts[5]!.url_sha256).not.toBe(receipts[0]!.url_sha256);
    // Without a query both digests are the same value.
    expect(receipts[6]!.url_sha256).toBe(receipts[6]!.path_sha256);
    expect(receipts[6]!.path_sha256).toBe(receipts[0]!.path_sha256);
    // A request that named no acceptable target has nothing to identify.
    await viaProxy(proxy, '/relative/path?x=1');
    expect(receipts[7]).toMatchObject({ outcome: 'refused', path_sha256: '', url_sha256: '' });
  });

  it('dials only the addresses admission pinned', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('reached by pin'));
    const { proxy, receipts } = await startProxy();

    // This name does not resolve anywhere: only the pinned address can carry the request.
    const pinned = await viaProxy(proxy, `http://range.example.invalid:${upstream.port}/pinned`);
    expect(pinned.status).toBe(200);
    expect(pinned.body).toBe('reached by pin');
    expect(upstream.hits[0]!.headers.host).toBe(`range.example.invalid:${upstream.port}`);

    expect(receipts.map((receipt) => receipt.outcome)).toEqual(['forwarded']);
    expect(receipts[0]!.origin).toBe(`http://range.example.invalid:${upstream.port}`);

    // The converse: this name does resolve to the listening upstream, but the pin points at an
    // address where nothing answers, so the request must not arrive.
    const elsewhere = await startProxy({
      requestTimeoutMs: 1500,
      admit: () => ({ allow: true, addresses: [{ address: '127.0.0.77', family: 4 }] }),
    });
    const misdirected = await viaProxy(
      elsewhere.proxy,
      `http://localhost:${upstream.port}/not-here`
    );
    expect(misdirected.status).toBe(502);
    expect(upstream.hits).toHaveLength(1);
    expect(upstream.connections()).toBe(1);
    expect(elsewhere.receipts.map((receipt) => receipt.outcome)).toEqual(['failed']);
  });

  it('serves keep-alive clients and a client that leaves mid-exchange', async () => {
    const upstream = await startUpstream((hit, res) => {
      if (hit.url === '/hang') return;
      res.end(`seen ${hit.url}`);
    });
    const { proxy, receipts } = await startProxy();
    const base = `http://127.0.0.1:${upstream.port}`;
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    cleanups.push(() => Promise.resolve(agent.destroy()));
    const request = (path: string): Promise<Reply> =>
      new Promise((resolve, reject) => {
        http
          .request(
            {
              host: '127.0.0.1',
              port: proxy.port,
              path: `${base}${path}`,
              headers: { host: hostOf(base), 'proxy-authorization': basic(TOKEN) },
              agent,
              setHost: false,
            },
            (res) => void collect(res).then(resolve, reject)
          )
          .on('error', reject)
          .end();
      });

    expect((await request('/one')).body).toBe('seen /one');
    expect((await request('/two')).body).toBe('seen /two');
    // One client socket carried both requests; upstream got one connection per request.
    expect(upstream.connections()).toBe(2);

    const leaving = net.connect(proxy.port, '127.0.0.1');
    await once(leaving, 'connect');
    leaving.write(
      `GET ${base}/hang HTTP/1.1\r\nHost: x\r\nProxy-Authorization: ${basic(TOKEN)}\r\n\r\n`
    );
    await eventually(() => expect(upstream.hits.map((hit) => hit.url)).toContain('/hang'));
    leaving.destroy();
    await eventually(() => expect(receipts).toHaveLength(3));
    expect(receipts[2]).toMatchObject({ outcome: 'failed', status: null, reason: 'client closed' });
    // A lane reads this reason as an exchange that got no answer of the proxy.
    expect(EGRESS_NO_REPLY_REASONS).toEqual(['client closed', 'proxy closed', 'proxy error']);
    await eventually(() => expect(upstream.openSockets()).toBe(0));
  });

  it('turns away clients beyond the socket limit', async () => {
    const { proxy, admitted, receipts } = await startProxy({ maxSockets: 2 });
    const held: net.Socket[] = [];
    for (let index = 0; index < 2; index += 1) {
      const socket = net.connect(proxy.port, '127.0.0.1');
      socket.on('error', () => undefined);
      await once(socket, 'connect');
      held.push(socket);
    }
    // The request is already in flight when the proxy turns the socket away, as with a real tool.
    const probe = async (): Promise<string> => {
      const socket = net.connect(proxy.port, '127.0.0.1');
      const text = readToEnd(socket);
      socket.write('GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
      return text;
    };
    await eventually(async () => expect(await probe()).toMatch(/^HTTP\/1\.1 503 /));
    const turnedAway = await probe();
    expect(turnedAway).toContain('Egress proxy is busy.');
    expect(turnedAway).toContain('x-panoptes-egress: refused');
    expect(admitted).toHaveLength(0);
    expect(receipts.length).toBeGreaterThanOrEqual(2);
    for (const receipt of receipts) {
      expect(receipt).toEqual({
        method: '',
        origin: '',
        path: '',
        path_sha256: '',
        url_sha256: '',
        status: null,
        outcome: 'refused',
        reason: 'too many connections',
        request_bytes: 0,
        response_bytes: 0,
        duration_ms: 0,
      });
    }
    expect(proxy.stats().refused).toBe(receipts.length);

    // Releasing a slot lets the next client in.
    const released = once(held[0]!, 'close');
    held[0]!.destroy();
    await released;
    await eventually(async () => expect(await probe()).toMatch(/^HTTP\/1\.1 407 /));
    held[1]!.destroy();
  });

  it('rejects unusable tokens, limits and signals at start', async () => {
    const admit = (): Promise<EgressAdmission> =>
      Promise.resolve({ allow: true, addresses: LOOPBACK });
    const signal = new AbortController().signal;
    for (const token of ['', 'short', 'has space in it 0123456789', 'a:b@c/0123456789abcdef']) {
      await expect(startEgressProxy({ admit, signal, token })).rejects.toThrow(
        'egress proxy token must be 16 to 256 URL-safe characters'
      );
    }
    for (const limits of [
      { requestTimeoutMs: 0 },
      { maxRequestBodyBytes: -1 },
      { maxResponseBodyBytes: 1.5 },
      { maxSockets: Number.NaN },
    ]) {
      await expect(startEgressProxy({ admit, signal, token: TOKEN, ...limits })).rejects.toThrow(
        'egress proxy limit is invalid'
      );
    }
    await expect(
      startEgressProxy({ admit, signal: AbortSignal.abort(), token: TOKEN })
    ).rejects.toThrow('egress proxy was aborted before it started');
  });

  it('survives an observer that throws or rejects', async () => {
    const upstream = await startUpstream((_hit, res) => res.end('ok'));
    let calls = 0;
    const { proxy } = await startProxy({
      onReceipt: () => {
        calls += 1;
        if (calls === 1) throw new Error('observer failed');
        return Promise.reject(new Error('observer rejected')) as unknown as undefined;
      },
    });
    const target = `http://127.0.0.1:${upstream.port}/`;

    expect((await viaProxy(proxy, target)).status).toBe(200);
    expect((await viaProxy(proxy, target)).status).toBe(200);
    expect(calls).toBe(2);
    expect(proxy.stats()).toEqual({ forwarded: 2, refused: 0, failed: 0 });
  });
});

describe('egress proxy: relayed header names', () => {
  it('relays only HTTP tokens of a bounded length as header names', () => {
    for (const name of [
      'X-Upstream',
      'content-type',
      'x_custom.header~1',
      "!#$%&'*+.^_`|~",
      // A token like any other: it is relayed as a name in a list, never as an object key.
      '__proto__',
      'constructor',
      'a'.repeat(256),
    ])
      expect(relayableHeaderName(name), name).toBe(true);
    for (const name of [
      '',
      'a'.repeat(257),
      'x header',
      'x:header',
      'x(header)',
      'x"header',
      'x/header',
      'x[0]',
      'x\theader',
      'x\r\nset-cookie',
      'x\u0000',
      'x\u00e9',
      '\u212a-header',
    ])
      expect(relayableHeaderName(name), JSON.stringify(name)).toBe(false);
  });

  it('relays a custom response header of the target and a custom request header of the tool', async () => {
    const upstream = await startUpstream((_hit, res) => {
      res.writeHead(200, [...['X-Range-Note', 'from the target'], ...['x_under.score~1', 'kept']]);
      res.end('ok');
    });
    const { proxy } = await startProxy();
    const reply = await viaProxy(proxy, `http://127.0.0.1:${upstream.port}/`, {
      headers: { 'X-Tool-Note': 'from the tool', 'x_tool.note~1': 'kept' },
    });
    expect(reply.status).toBe(200);
    expect(reply.rawHeaders).toEqual(
      expect.arrayContaining(['X-Range-Note', 'from the target', 'x_under.score~1', 'kept'])
    );
    const hit = upstream.hits[0]!;
    expect(hit.rawHeaders).toEqual(
      expect.arrayContaining(['X-Tool-Note', 'from the tool', 'x_tool.note~1', 'kept'])
    );
  });
});

describe('egress proxy: HTTPS interception', SLOW, () => {
  const upstreamAuthority = createEgressAuthority();

  it('intercepts CONNECT, admits the inner request and forwards over verified TLS', async () => {
    const upstream = await startUpstream((hit, res) => {
      res.writeHead(200, { 'content-type': 'text/plain', 'x-upstream': 'tls' });
      res.end(`secure ${hit.method} ${hit.url} ${hit.body.toString()}`);
    }, upstreamAuthority.issue('localhost'));
    const { proxy, receipts, admitted } = await startProxy({
      upstreamCa: upstreamAuthority.certPem,
    });
    const authority = `localhost:${upstream.port}`;

    const secure = await secureTunnel(proxy, authority, 'localhost');
    // The client is talking to the proxy's own leaf, not to the upstream certificate.
    expect(secure.authorized).toBe(true);
    expect(secure.alpnProtocol).toBe('http/1.1');
    const presented = secure.getPeerX509Certificate()!;
    const interceptionCa = new X509Certificate(proxy.caCertPem);
    expect(presented.checkIssued(interceptionCa)).toBe(true);
    expect(presented.verify(interceptionCa.publicKey)).toBe(true);
    expect(presented.checkHost('localhost')).toBe('localhost');
    expect(presented.checkIssued(new X509Certificate(upstreamAuthority.certPem))).toBe(false);
    expect(interceptionCa.subject).toBe('CN=Panoptes red-team egress (ephemeral)');

    const reply = await inTunnel(secure, '/path?x=1', {
      method: 'POST',
      host: authority,
      body: 'synthetic-body',
      headers: { 'proxy-authorization': basic(TOKEN), 'x-inner': 'kept' },
    });

    expect(reply.status).toBe(200);
    expect(reply.body).toBe('secure POST /path?x=1 synthetic-body');
    expect(reply.headers['x-upstream']).toBe('tls');
    expect(admitted).toEqual([
      { href: `https://${authority}/path?x=1`, method: 'POST', intercepted: true },
    ]);
    const hit = upstream.hits[0]!;
    expect(hit.headers.host).toBe(authority);
    expect(hit.headers['x-inner']).toBe('kept');
    expect(hit.headers).not.toHaveProperty('proxy-authorization');
    expect(receipts).toEqual([
      expect.objectContaining({
        method: 'POST',
        origin: `https://${authority}`,
        path: '/path',
        status: 200,
        outcome: 'forwarded',
        request_bytes: 'synthetic-body'.length,
        response_bytes: reply.body.length,
      }),
    ]);
    expect(proxy.stats()).toEqual({ forwarded: 1, refused: 0, failed: 0 });
  });

  it('intercepts IP-literal authorities with an iPAddress leaf', async () => {
    const upstream = await startUpstream(
      (hit, res) => res.end(`ip ${hit.url}`),
      upstreamAuthority.issue('127.0.0.1')
    );
    const { proxy, admitted } = await startProxy({ upstreamCa: upstreamAuthority.certPem });
    const authority = `127.0.0.1:${upstream.port}`;

    const secure = await secureTunnel(proxy, authority, undefined);
    expect(secure.authorized).toBe(true);
    expect(secure.getPeerX509Certificate()!.checkIP('127.0.0.1')).toBe('127.0.0.1');
    const reply = await inTunnel(secure, '/by-ip', { host: authority });

    expect(reply.status).toBe(200);
    expect(reply.body).toBe('ip /by-ip');
    expect(admitted).toEqual([
      { href: `https://${authority}/by-ip`, method: 'GET', intercepted: true },
    ]);
  });

  it('answers 403 inside the tunnel when admission refuses, without contacting upstream', async () => {
    const upstream = await startUpstream(
      (_hit, res) => res.end('should not happen'),
      upstreamAuthority.issue('localhost')
    );
    const { proxy, receipts, admitted } = await startProxy({
      upstreamCa: upstreamAuthority.certPem,
      admit: () => ({ allow: false, reason: 'path excluded' }),
    });
    const authority = `localhost:${upstream.port}`;

    const secure = await secureTunnel(proxy, authority, 'localhost');
    const reply = await inTunnel(secure, '/admin/delete?id=7', {
      method: 'DELETE',
      // The inner Host header does not choose the target; the CONNECT authority does.
      host: 'other.example.invalid',
    });

    expect(reply.status).toBe(403);
    expect(reply.headers['x-panoptes-egress']).toBe('refused');
    expect(reply.body).toBe('Request refused by the egress policy.\n');
    expect(upstream.connections()).toBe(0);
    expect(admitted).toEqual([
      { href: `https://${authority}/admin/delete?id=7`, method: 'DELETE', intercepted: true },
    ]);
    expect(receipts).toEqual([
      expect.objectContaining({
        method: 'DELETE',
        origin: `https://${authority}`,
        path: '/admin/delete',
        status: null,
        outcome: 'refused',
        reason: 'path excluded',
      }),
    ]);
  });

  it('injects admitted credentials over HTTPS only, replacing what the client sent', async () => {
    const upstream = await startUpstream(
      (hit, res) => res.end(`seen ${hit.url}`),
      upstreamAuthority.issue('localhost')
    );
    const clear = await startUpstream((_hit, res) => res.end('should not happen'));
    const sealed = 'Bearer sealed-principal-synthetic-0001';
    const sealedCookie = 'session=sealed-cookie-synthetic-0001';
    const fromTool = 'Bearer tool-supplied-synthetic';
    let verdict: EgressAdmission = { allow: true, addresses: LOOPBACK };
    const { proxy, receipts } = await startProxy({
      upstreamCa: upstreamAuthority.certPem,
      admit: () => verdict,
    });
    const authority = `localhost:${upstream.port}`;
    const send = async (
      path: string,
      headers: Record<string, string | string[]> = {}
    ): Promise<Reply> =>
      inTunnel(await secureTunnel(proxy, authority, 'localhost'), path, {
        host: authority,
        headers,
      });
    const linesNamed = (hit: Hit, name: string): number =>
      hit.rawHeaders.filter((entry, index) => index % 2 === 0 && entry.toLowerCase() === name)
        .length;

    // Injected values win over every spelling the client used, and arrive exactly once.
    verdict = {
      allow: true,
      addresses: LOOPBACK,
      headers: { Authorization: sealed, cookie: sealedCookie },
    };
    const replaced = await send('/replaced', {
      AUTHORIZATION: fromTool,
      Cookie: ['tool=1', 'tool=2'],
      'X-Other': 'kept',
    });
    expect(replaced.status).toBe(200);
    expect(upstream.hits[0]!.headers.authorization).toBe(sealed);
    expect(upstream.hits[0]!.headers.cookie).toBe(sealedCookie);
    expect(upstream.hits[0]!.headers['x-other']).toBe('kept');
    expect(linesNamed(upstream.hits[0]!, 'authorization')).toBe(1);
    expect(linesNamed(upstream.hits[0]!, 'cookie')).toBe(1);

    // They are added when the client sent none, or tried to mark the header hop-by-hop.
    verdict = { allow: true, addresses: LOOPBACK, headers: { authorization: sealed } };
    await send('/added');
    await send('/hop', { authorization: fromTool, connection: 'authorization, close' });
    expect(upstream.hits[1]!.headers.authorization).toBe(sealed);
    expect(upstream.hits[1]!.headers).not.toHaveProperty('cookie');
    expect(upstream.hits[2]!.headers.authorization).toBe(sealed);
    // The longest accepted value.
    const longest = `Bearer ${'v'.repeat(8185)}`;
    expect(longest).toHaveLength(8192);
    verdict = { allow: true, addresses: LOOPBACK, headers: { authorization: longest } };
    expect((await send('/longest')).status).toBe(200);
    expect(upstream.hits[3]!.headers.authorization).toBe(longest);

    // With nothing injected, the client's own headers pass through untouched.
    for (const headers of [undefined, {}]) {
      verdict = { allow: true, addresses: LOOPBACK, ...(headers === undefined ? {} : { headers }) };
      await send('/untouched', { Authorization: fromTool, Cookie: 'tool=1' });
      expect(upstream.hits.at(-1)!.headers.authorization).toBe(fromTool);
      expect(upstream.hits.at(-1)!.headers.cookie).toBe('tool=1');
    }
    expect(upstream.hits).toHaveLength(6);

    // A credential never leaves in clear text: injection on an http target refuses the exchange.
    verdict = { allow: true, addresses: LOOPBACK, headers: { authorization: sealed } };
    const plain = await viaProxy(proxy, `http://127.0.0.1:${clear.port}/clear`, {
      headers: { authorization: fromTool },
    });
    expect(plain.status).toBe(403);
    expect(plain.headers['x-panoptes-egress']).toBe('refused');
    expect(plain.body).toBe('Request refused by the egress policy.\n');
    expect(clear.connections()).toBe(0);
    // An empty set injects nothing, so a plain target is still reachable.
    verdict = { allow: true, addresses: LOOPBACK, headers: {} };
    expect((await viaProxy(proxy, `http://127.0.0.1:${clear.port}/no-credential`)).status).toBe(
      200
    );
    expect(clear.hits).toHaveLength(1);

    // Anything but a well-formed authorization or cookie value refuses the exchange.
    const unacceptable: unknown[] = [
      { 'x-api-key': sealed },
      { authorization: sealed, 'x-forwarded-for': '127.0.0.1' },
      { host: 'elsewhere.example.invalid' },
      { 'proxy-authorization': sealed },
      { authorization: `${sealed}\r\nx-injected: 1` },
      { cookie: `${sealedCookie}\nx-injected: 1` },
      { authorization: `${sealed}\rx` },
      { authorization: `${sealed}\u0000` },
      { authorization: `${sealed}\u0001` },
      { authorization: `${sealed}\u2603` },
      { authorization: 'v'.repeat(8193) },
      { authorization: 42 },
      { authorization: [sealed] },
      { authorization: null },
      { Authorization: sealed, authorization: sealed },
      [['authorization', sealed]],
      'authorization',
      null,
    ];
    const before = receipts.length;
    for (const headers of unacceptable) {
      verdict = { allow: true, addresses: LOOPBACK, headers } as unknown as EgressAdmission;
      const refused = await send('/refused?probe=1', { authorization: fromTool });
      expect(refused.status, JSON.stringify(headers).slice(0, 60)).toBe(403);
      expect(refused.body).toBe('Request refused by the egress policy.\n');
    }
    expect(upstream.hits).toHaveLength(6);
    expect(receipts.slice(before)).toHaveLength(unacceptable.length);
    for (const receipt of receipts.slice(before)) {
      expect(receipt).toMatchObject({
        origin: `https://${authority}`,
        path: '/refused',
        status: null,
        outcome: 'refused',
        reason: 'admission failed',
      });
    }

    // No header value, injected or client-sent, reaches a receipt.
    const serialized = JSON.stringify(receipts);
    for (const secret of ['sealed-', 'tool-supplied', 'Bearer', 'session=', 'vvvv']) {
      expect(serialized).not.toContain(secret);
    }
    for (const receipt of receipts) {
      expect(Object.keys(receipt).sort()).toEqual(
        [
          'duration_ms',
          'method',
          'origin',
          'outcome',
          'path',
          'path_sha256',
          ...(receipt.reason === undefined ? [] : ['reason']),
          'request_bytes',
          'response_bytes',
          'status',
          'url_sha256',
        ].sort()
      );
    }
  });

  it('answers 502 when the upstream certificate is not trusted or names another host', async () => {
    const upstream = await startUpstream(
      (_hit, res) => res.end('should not be readable'),
      upstreamAuthority.issue('localhost')
    );
    const untrusting = await startProxy();
    const authority = `localhost:${upstream.port}`;

    const secure = await secureTunnel(untrusting.proxy, authority, 'localhost');
    const reply = await inTunnel(secure, '/secret?x=1', { host: authority });
    expect(reply.status).toBe(502);
    expect(reply.headers['x-panoptes-egress']).toBe('failed');
    expect(reply.body).toBe('Upstream request failed.\n');
    expect(untrusting.receipts).toEqual([
      expect.objectContaining({
        origin: `https://${authority}`,
        path: '/secret',
        status: null,
        outcome: 'failed',
        reason: 'upstream request failed',
      }),
    ]);

    // Trusted issuer, but the certificate is for `localhost`, not for this name.
    const trusting = await startProxy({ upstreamCa: upstreamAuthority.certPem });
    const otherName = `mismatch.example.invalid:${upstream.port}`;
    const mismatched = await secureTunnel(trusting.proxy, otherName, 'mismatch.example.invalid');
    const second = await inTunnel(mismatched, '/', { host: otherName });
    expect(second.status).toBe(502);
    expect(upstream.hits).toHaveLength(0);
    expect(trusting.proxy.stats()).toEqual({ forwarded: 0, refused: 0, failed: 1 });
  });

  it('requires the proxy token on CONNECT and validates the authority', async () => {
    const { proxy, receipts, admitted } = await startProxy();

    for (const authorization of [null, basic('synthetic-egress-token-0002'), `Bearer ${TOKEN}`]) {
      const refused = await connectTunnel(proxy, 'localhost:443', authorization);
      expect(refused.status).toBe(407);
      expect(refused.headers['proxy-authenticate']).toBe('Basic realm="panoptes"');
      expect(refused.headers['x-panoptes-egress']).toBe('refused');
    }
    const malformed = [
      'localhost',
      'localhost:0',
      'localhost:65536',
      'localhost:https',
      'local_host:443',
      'user@localhost:443',
      '[::1:443',
      '[not-v6]:443',
      ':443',
      `${'a'.repeat(64)}.example.invalid:443`,
    ];
    for (const authority of malformed) {
      const refused = await connectTunnel(proxy, authority);
      expect(refused.status, authority).toBe(400);
    }

    expect(admitted).toHaveLength(0);
    expect(receipts).toHaveLength(3 + malformed.length);
    expect(receipts.slice(0, 3).map((receipt) => receipt.reason)).toEqual(
      new Array(3).fill('proxy authentication required')
    );
    for (const receipt of receipts) {
      expect(receipt).toMatchObject({
        method: 'CONNECT',
        origin: '',
        path: '',
        status: null,
        outcome: 'refused',
      });
    }
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 3 + malformed.length, failed: 0 });
  });

  it('admits every keep-alive and pipelined request inside one tunnel', async () => {
    const upstream = await startUpstream(
      (hit, res) => res.end(`[${hit.url}]`),
      upstreamAuthority.issue('localhost')
    );
    const { proxy, receipts, admitted } = await startProxy({
      upstreamCa: upstreamAuthority.certPem,
      admit: (info) =>
        info.url.pathname === '/blocked'
          ? { allow: false, reason: 'blocked' }
          : { allow: true, addresses: LOOPBACK },
    });
    const authority = `localhost:${upstream.port}`;
    const secure = await secureTunnel(proxy, authority, 'localhost');
    const text = readToEnd(secure);

    // Three requests in one write: the second is refused, the third still gets through.
    secure.write(
      `GET /first HTTP/1.1\r\nHost: ${authority}\r\n\r\n` +
        `GET /blocked HTTP/1.1\r\nHost: ${authority}\r\n\r\n` +
        `GET /third HTTP/1.1\r\nHost: ${authority}\r\nConnection: close\r\n\r\n`
    );
    const transcript = await text;

    const statuses = [...transcript.matchAll(/HTTP\/1\.1 (\d{3})/g)].map((match) => match[1]);
    expect(statuses).toEqual(['200', '403', '200']);
    expect(transcript.indexOf('[/first]')).toBeGreaterThan(0);
    expect(transcript.indexOf('[/third]')).toBeGreaterThan(transcript.indexOf('[/first]'));
    expect(admitted.map((entry) => entry.href)).toEqual([
      `https://${authority}/first`,
      `https://${authority}/blocked`,
      `https://${authority}/third`,
    ]);
    expect(upstream.hits.map((hit) => hit.url)).toEqual(['/first', '/third']);
    expect(receipts.map((receipt) => receipt.outcome).sort()).toEqual([
      'forwarded',
      'forwarded',
      'refused',
    ]);
    expect(proxy.stats()).toEqual({ forwarded: 2, refused: 1, failed: 0 });
  });

  it('refuses absolute-form targets, upgrades and nested CONNECT inside a tunnel', async () => {
    const { proxy, receipts, admitted } = await startProxy();
    const authority = 'scope.example.invalid:8443';

    const absolute = await inTunnel(
      await secureTunnel(proxy, authority, 'scope.example.invalid'),
      'http://elsewhere.example.invalid/x',
      { host: authority }
    );
    expect(absolute.status).toBe(400);
    const upgrade = await inTunnel(
      await secureTunnel(proxy, authority, 'scope.example.invalid'),
      '/socket',
      { host: authority, headers: { connection: 'Upgrade', upgrade: 'websocket' } }
    );
    expect(upgrade.status).toBe(501);
    const trace = await inTunnel(
      await secureTunnel(proxy, authority, 'scope.example.invalid'),
      '/x',
      { host: authority, method: 'TRACE' }
    );
    expect(trace.status).toBe(405);

    const nested = await secureTunnel(proxy, authority, 'scope.example.invalid');
    const text = readToEnd(nested);
    nested.write(
      `CONNECT elsewhere.example.invalid:443 HTTP/1.1\r\nHost: elsewhere.example.invalid:443\r\n` +
        `Proxy-Authorization: ${basic(TOKEN)}\r\n\r\n`
    );
    expect(await text).toMatch(/^HTTP\/1\.1 405 /);

    expect(admitted).toHaveLength(0);
    expect(receipts.map((receipt) => [receipt.method, receipt.outcome, receipt.reason])).toEqual([
      ['GET', 'refused', 'request target not accepted'],
      ['GET', 'refused', 'upgrade not supported'],
      ['TRACE', 'refused', 'method not allowed'],
      ['CONNECT', 'refused', 'method not allowed'],
    ]);
    expect(receipts[1]).toMatchObject({ origin: `https://${authority}`, path: '/socket' });
  });

  it('closes a tunnel that does not speak TLS, HTTP, or finish its request head', async () => {
    // This bounds the handshake and request-head deadlines too; the passing handshakes below
    // need room to finish on a loaded machine.
    const { proxy, receipts, admitted } = await startProxy({ requestTimeoutMs: 1500 });
    const authority = 'scope.example.invalid:443';

    // Not TLS at all: the handshake fails and the socket closes.
    const plaintext = await connectTunnel(proxy, authority);
    const plaintextClosed = readToEnd(plaintext.socket);
    plaintext.socket.write('GET / HTTP/1.1\r\nHost: scope.example.invalid\r\n\r\n');
    expect(await plaintextClosed).not.toContain('HTTP/1.1 200');

    // Silent after CONNECT: the handshake deadline closes it.
    const silent = await connectTunnel(proxy, authority);
    await readToEnd(silent.socket);

    // TLS, but not HTTP inside it.
    const garbage = await secureTunnel(proxy, authority, 'scope.example.invalid');
    const garbageText = readToEnd(garbage);
    garbage.write('\u0001\u0002 this is not http\r\n\r\n');
    expect(await garbageText).toMatch(/^HTTP\/1\.1 400 /);

    // TLS and HTTP, but the request head never completes.
    const stalled = await secureTunnel(proxy, authority, 'scope.example.invalid');
    const stalledText = readToEnd(stalled);
    stalled.write(`GET /partial HTTP/1.1\r\nHost: ${authority}\r\nX-Slow: `);
    expect(await stalledText).toMatch(/^HTTP\/1\.1 408 /);

    // A client that trusts only its own roots refuses the interception leaf.
    const distrusting = await connectTunnel(proxy, authority);
    const rejected = tls.connect({
      socket: distrusting.socket,
      servername: 'scope.example.invalid',
      ca: upstreamAuthority.certPem,
    });
    const [error] = (await once(rejected, 'error')) as [NodeJS.ErrnoException];
    expect(error.code).toMatch(/^UNABLE_TO_(VERIFY_LEAF_SIGNATURE|GET_ISSUER_CERT_LOCALLY)$/);

    expect(admitted).toHaveLength(0);
    expect(receipts).toHaveLength(0);
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 0, failed: 0 });
  });

  it('accepts a client that sends its ClientHello together with the CONNECT', async () => {
    const upstream = await startUpstream(
      (hit, res) => res.end(`early ${hit.url}`),
      upstreamAuthority.issue('localhost')
    );
    const { proxy, admitted } = await startProxy({ upstreamCa: upstreamAuthority.certPem });
    const authority = `localhost:${upstream.port}`;
    const raw = net.connect(proxy.port, '127.0.0.1');
    raw.on('error', () => undefined);
    cleanups.push(() => {
      raw.destroy();
      return Promise.resolve();
    });
    await once(raw, 'connect');

    // A pipe that prefixes the first TLS flight with the CONNECT head, in one write, and removes
    // the proxy's "200 Connection Established" from what TLS reads back.
    let sentConnect = false;
    let established = false;
    let statusLine = '';
    let pending = Buffer.alloc(0);
    const pipe = new Duplex({
      read: () => undefined,
      write: (chunk: Buffer, _encoding, callback) => {
        if (sentConnect) {
          raw.write(chunk, callback);
          return;
        }
        sentConnect = true;
        const head =
          `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
          `Proxy-Authorization: ${basic(TOKEN)}\r\n\r\n`;
        raw.write(Buffer.concat([Buffer.from(head), chunk]), callback);
      },
    });
    raw.on('data', (chunk: Buffer) => {
      if (established) {
        pipe.push(chunk);
        return;
      }
      pending = Buffer.concat([pending, chunk]);
      const end = pending.indexOf('\r\n\r\n');
      if (end < 0) return;
      statusLine = pending.subarray(0, end).toString();
      established = true;
      pipe.push(pending.subarray(end + 4));
    });
    raw.on('close', () => pipe.destroy());

    const secure = tls.connect({ socket: pipe, servername: 'localhost', ca: proxy.caCertPem });
    secure.on('error', () => undefined);
    await once(secure, 'secureConnect');
    const reply = await inTunnel(secure, '/early', { host: authority });

    expect(statusLine).toBe('HTTP/1.1 200 Connection Established');
    expect(reply.status).toBe(200);
    expect(reply.body).toBe('early /early');
    expect(admitted).toEqual([
      { href: `https://${authority}/early`, method: 'GET', intercepted: true },
    ]);
  });
});

describe('egress proxy: lifecycle', SLOW, () => {
  it('destroys every client and upstream socket when the signal aborts', async () => {
    const hanging = await startUpstream(() => undefined);
    const { proxy, receipts, controller } = await startProxy();

    const idle = net.connect(proxy.port, '127.0.0.1');
    idle.on('error', () => undefined);
    await once(idle, 'connect');
    const idleClosed = once(idle, 'close');
    const inFlight = viaProxy(proxy, `http://127.0.0.1:${hanging.port}/slow`).then(
      () => 'answered',
      () => 'reset'
    );
    await eventually(() => expect(hanging.hits).toHaveLength(1));
    const tunnel = await secureTunnel(proxy, 'scope.example.invalid:443', 'scope.example.invalid');
    const tunnelClosed = once(tunnel, 'close');
    // An admission that is still pending at the abort and is only answered afterwards.
    let pendingAdmissions = 0;
    let answerAdmission: (verdict: EgressAdmission) => void = () => undefined;
    const late = await startProxy({
      admit: () =>
        new Promise<EgressAdmission>((resolve) => {
          pendingAdmissions += 1;
          answerAdmission = resolve;
        }),
    });
    const lateRequest = viaProxy(late.proxy, `http://127.0.0.1:${hanging.port}/late`).then(
      () => 'answered',
      () => 'reset'
    );
    await eventually(() => expect(pendingAdmissions).toBe(1));

    controller.abort();
    late.controller.abort();

    await Promise.all([idleClosed, tunnelClosed]);
    expect(await inFlight).toBe('reset');
    expect(await lateRequest).toBe('reset');
    await eventually(() => expect(hanging.openSockets()).toBe(0));
    await proxy.close();
    await late.proxy.close();
    expect(await connectError(proxy.port)).toBe('ECONNREFUSED');
    expect(await connectError(late.proxy.port)).toBe('ECONNREFUSED');
    expect(receipts).toEqual([
      expect.objectContaining({ outcome: 'failed', status: null, reason: 'proxy closed' }),
    ]);
    expect(proxy.stats()).toEqual({ forwarded: 0, refused: 0, failed: 1 });
    // The admission that is answered after the abort never opens an upstream socket.
    answerAdmission({ allow: true, addresses: LOOPBACK });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(hanging.connections()).toBe(1);
    expect(late.receipts).toEqual([
      expect.objectContaining({ outcome: 'failed', reason: 'proxy closed' }),
    ]);
  });

  it('closes idempotently and listens on loopback only', async () => {
    const { proxy } = await startProxy();
    expect(proxy.url.startsWith('http://panoptes:')).toBe(true);
    expect(await connectError(proxy.port)).toBe('connected');

    const first = proxy.close();
    const second = proxy.close();
    expect(second).toBe(first);
    await first;
    await proxy.close();
    expect(await connectError(proxy.port)).toBe('ECONNREFUSED');
  });
});
