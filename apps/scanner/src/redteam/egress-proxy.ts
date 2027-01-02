// Loopback forward proxy that keeps third-party red-team tools inside the engagement scope.
// A tool is pointed at this proxy for the duration of one job. Every request it makes, including
// each request inside HTTPS (which is intercepted with a per-job ephemeral authority), is shown to
// the caller's admission function first. Only admitted requests leave the scanner, and they leave
// on sockets pinned to the addresses that admission validated. URLs, headers and bodies are never
// logged or placed in errors; receipts carry the origin, the path and two digests that identify
// the exact URL, never the query string, a header value or a body.

import { createHash, timingSafeEqual } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import http, { type ClientRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import { BlockList, isIP, type AddressInfo, type Socket } from 'node:net';
import type { Duplex } from 'node:stream';
import tls from 'node:tls';
import { namesMethodOverride } from '@panoptes/core';
import { pinnedLookup } from '../net.js';
import { createEgressAuthority } from './egress-cert.js';

/** The character sets a request body may declare and still be searched for a method override. */
const SEARCHABLE_CHARSETS: ReadonlySet<string> = new Set([
  'utf-8',
  'utf8',
  'us-ascii',
  'ascii',
  'iso-8859-1',
  'latin1',
]);
const CHARSET_PARAMETER = /charset\s*=\s*"?([^";,\s]*)/gi;
// The RFC 2231 forms of the parameter (`charset*=`, `charset*0=`, `charset*0*=`). They can name
// any character set in an encoded value, so a body that declares one is not searched or sent.
const EXTENDED_CHARSET_PARAMETER = /charset\s*\*/i;

export type EgressAdmission =
  | {
      readonly allow: true;
      readonly addresses: readonly LookupAddress[];
      /**
       * Credentials the proxy adds to the upstream request so the tool never holds them. Only
       * `authorization` and `cookie` are accepted, only for an https target, and each replaces
       * whatever the client sent under that name.
       */
      readonly headers?: Readonly<Record<string, string>>;
    }
  | { readonly allow: false; readonly reason: string };

export interface EgressRequestInfo {
  readonly url: URL;
  readonly method: string;
  readonly intercepted: boolean;
}

export interface EgressReceipt {
  readonly method: string;
  /** scheme://host[:port]; empty when the request never named an acceptable target. */
  readonly origin: string;
  /** Pathname only, never the query string. */
  readonly path: string;
  /**
   * SHA-256 (hex) of the origin and the whole pathname, and of the origin, the pathname and the
   * query string. They tell two requests to one path apart without carrying the query. Both are
   * empty when the request never named an acceptable target.
   */
  readonly path_sha256: string;
  readonly url_sha256: string;
  /** Upstream status, null when refused or failed. */
  readonly status: number | null;
  readonly outcome: 'forwarded' | 'refused' | 'failed';
  /** Admission reason when refused; fixed text when failed. */
  readonly reason?: string;
  readonly request_bytes: number;
  readonly response_bytes: number;
  readonly duration_ms: number;
}

export interface EgressProxyOptions {
  readonly admit: (info: EgressRequestInfo) => Promise<EgressAdmission>;
  readonly onReceipt?: (receipt: EgressReceipt) => void;
  readonly signal: AbortSignal;
  /** Required proxy credential: 16 to 256 characters from [A-Za-z0-9._~-]. */
  readonly token: string;
  /** Extra trust root for upstream TLS; tests only. */
  readonly upstreamCa?: string | Buffer;
  /** Total time allowed for one upstream exchange. Default 15 seconds. */
  readonly requestTimeoutMs?: number;
  /** Default 1 MiB. */
  readonly maxRequestBodyBytes?: number;
  /** Default 8 MiB. */
  readonly maxResponseBodyBytes?: number;
  /** Concurrent client sockets. Default 64. */
  readonly maxSockets?: number;
}

export interface EgressProxy {
  readonly port: number;
  /** http://panoptes:<token>@127.0.0.1:<port> */
  readonly url: string;
  /** The interception authority, for tools that verify TLS. */
  readonly caCertPem: string;
  readonly stats: () => { forwarded: number; refused: number; failed: number };
  close(): Promise<void>;
}

/**
 * The receipt reason of a connection that was turned away because every socket was taken. Such a
 * receipt names no target: the request behind it was never read.
 */
export const EGRESS_TURNED_AWAY = 'too many connections';

/**
 * The receipt reasons of an exchange that ended without an answer of the proxy: the client
 * left, or the proxy closed. Whatever the client had read until then came from the target.
 */
export const EGRESS_NO_REPLY_REASONS = ['client closed', 'proxy closed', 'proxy error'] as const;
type NoReplyReason = (typeof EGRESS_NO_REPLY_REASONS)[number];

const LISTEN_HOST = '127.0.0.1';
const PROXY_USER = 'panoptes';
const MAX_HEADER_BYTES = 32 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_REQUEST_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BODY_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_SOCKETS = 64;
const MAX_HEADERS_TIMEOUT_MS = 10_000;
const KEEP_ALIVE_TIMEOUT_MS = 5_000;
const REPLY_LINGER_MS = 2_000;
const MAX_PINNED_ADDRESSES = 32;
const MAX_AUTHORITY_CHARS = 261;
const MAX_RECEIPT_PATH_CHARS = 2_048;
const MAX_RECEIPT_REASON_CHARS = 300;
const MAX_INJECTED_VALUE_CHARS = 8_192;
// Lower-case name admission may inject, mapped to the spelling sent upstream.
const INJECTABLE_HEADERS: ReadonlyMap<string, string> = new Map([
  ['authorization', 'Authorization'],
  ['cookie', 'Cookie'],
]);
const MARKER_HEADER = 'x-panoptes-egress';
const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const ALLOW_HEADER = [...ALLOWED_METHODS].join(', ');
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);
// Headers that ask a target to act on another path or method than the request line names.
// Admission judged the request line, so these never travel with it.
const OVERRIDE_HEADERS = new Set([
  'x-http-method',
  'x-method',
  'x-tunneled-method',
  'x-request-uri',
  'request-uri',
  'x-proxy-url',
  'x-waws-unencoded-url',
  'x-envoy-original-path',
  'x-ms-original-url',
  'x-invoke-path',
  'x-matched-path',
  // Headers that name another host than the admitted authority.
  'forwarded',
  'x-forwarded-host',
  'x-forwarded-server',
  'x-host',
  'x-http-host-override',
]);
const OVERRIDE_PATTERN =
  /(?:^|-)(?:original|rewrite|rewritten|override|forwarded)-(?:url|uri|path|prefix|method)$/;
// Every header of these two families restates a part of the request for the target to act on.
const OVERRIDE_PREFIX = /^x-(?:original|rewrite)-/;
/** Whether a header could make the target act on another host, path or method. */
function overridesTarget(name: string): boolean {
  const normal = name.toLowerCase().replaceAll('_', '-');
  return (
    OVERRIDE_HEADERS.has(normal) ||
    OVERRIDE_PATTERN.test(normal) ||
    OVERRIDE_PREFIX.test(normal) ||
    normal.includes('method-override')
  );
}

// Fixed reply bodies. Nothing from the request, the admission reason or an error is echoed.
const REPLY_TEXT: Readonly<Record<number, string>> = {
  400: 'Request target not accepted by the egress proxy.',
  403: 'Request refused by the egress policy.',
  405: 'Method not allowed by the egress proxy.',
  407: 'Proxy authentication required.',
  408: 'Request timed out at the egress proxy.',
  413: 'Request body exceeds the egress proxy limit.',
  431: 'Request headers exceed the egress proxy limit.',
  501: 'Protocol upgrades are not supported by the egress proxy.',
  502: 'Upstream request failed.',
  503: 'Egress proxy is busy.',
};

type Outcome = EgressReceipt['outcome'];
type HeaderBag = Record<string, string | string[]>;

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$/;
/**
 * Whether a header name that the other side sent may be relayed: an HTTP token of a bounded
 * length. Any other name is dropped, whatever parser let it through.
 */
export function relayableHeaderName(name: string): boolean {
  return HEADER_NAME.test(name);
}

/** What one admitted request dials and sends: captured before admission so it cannot drift. */
interface Target {
  readonly href: string;
  readonly secure: boolean;
  /** Bare host for the socket and SNI: no brackets, no trailing dot. */
  readonly host: string;
  readonly port: number;
  readonly hostHeader: string;
  readonly path: string;
}

interface Tunnel {
  /** https://host[:port] of the CONNECT authority this TLS stream was opened for. */
  readonly origin: string;
}

interface Limits {
  readonly requestTimeoutMs: number;
  readonly maxRequestBodyBytes: number;
  readonly maxResponseBodyBytes: number;
  readonly maxSockets: number;
}

interface ProxyContext {
  readonly limits: Limits;
  readonly admit: EgressProxyOptions['admit'];
  readonly upstreamContext: tls.SecureContext | undefined;
  readonly exchanges: Set<Exchange>;
  closed(): boolean;
  authorized(header: string | undefined): boolean;
  record(receipt: EgressReceipt): void;
}

function sha256(value: string | Uint8Array): Buffer {
  return createHash('sha256').update(value).digest();
}

/**
 * The digests a receipt carries for a target. `parseNucleiActiveOutput` computes the same two
 * values for a reported match, so a match can be compared with the request it came from.
 */
function targetDigests(url: URL): { path: string; url: string } {
  const path = `${url.origin}${url.pathname}`;
  return {
    path: sha256(path).toString('hex'),
    url: sha256(`${path}${url.search}`).toString('hex'),
  };
}

/** How many header lines of a request carry the given name. */
function headerCount(message: IncomingMessage, lowerName: string): number {
  let count = 0;
  for (let index = 0; index + 1 < message.rawHeaders.length; index += 2)
    if ((message.rawHeaders[index] ?? '').toLowerCase() === lowerName) count += 1;
  return count;
}

function positiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) throw new Error('egress proxy limit is invalid');
  return value;
}

/** The declared body length: null when none is declared, infinite when it is not a plain count. */
function declaredLength(message: IncomingMessage): number | null {
  const value = message.headers['content-length'];
  if (value === undefined) return null;
  // A value that is not a digit string exceeds every cap instead of reading as "no body".
  return /^[0-9]+$/.test(value) ? Number(value) : Number.POSITIVE_INFINITY;
}

/** Header names the sender marked as per-connection, plus the standard hop-by-hop set. */
function hopByHop(message: IncomingMessage): Set<string> {
  const names = new Set(HOP_BY_HOP);
  for (const token of (message.headers.connection ?? '').split(',')) {
    const name = token.trim().toLowerCase();
    if (name !== '') names.add(name);
  }
  return names;
}

/**
 * Validates the headers admission asked the proxy to add. Returns them keyed by lower-case name,
 * or null when any entry is unacceptable; the values are never echoed anywhere.
 */
function injectedHeaders(candidate: unknown, secure: boolean): ReadonlyMap<string, string> | null {
  const accepted = new Map<string, string>();
  if (candidate === undefined) return accepted;
  if (typeof candidate !== 'object' || candidate === null || Array.isArray(candidate)) return null;
  for (const [name, value] of Object.entries(candidate as Record<string, unknown>)) {
    const lower = name.toLowerCase();
    if (!INJECTABLE_HEADERS.has(lower) || accepted.has(lower)) return null;
    if (typeof value !== 'string' || value.length > MAX_INJECTED_VALUE_CHARS) return null;
    // CR, LF, NUL and every other byte Node would refuse to put in a header value.
    if (/[^\t\x20-\x7e\x80-\xff]/.test(value)) return null;
    accepted.set(lower, value);
  }
  // A credential must never leave in clear text.
  if (accepted.size > 0 && !secure) return null;
  return accepted;
}

function upstreamHeaders(
  req: IncomingMessage,
  hostHeader: string,
  injected: ReadonlyMap<string, string>,
  bufferedLength?: number
): HeaderBag {
  const drop = hopByHop(req);
  // The authority comes from the admitted URL, the proxy answered `Expect: 100-continue` itself,
  // and body framing is restated below from what the parser enforced.
  drop.add('host').add('expect').add('content-length');
  const grouped = new Map<string, { name: string; values: string[] }>();
  for (let index = 0; index + 1 < req.rawHeaders.length; index += 2) {
    const name = req.rawHeaders[index] ?? '';
    const lower = name.toLowerCase();
    if (!relayableHeaderName(name) || drop.has(lower) || overridesTarget(lower)) continue;
    const entry = grouped.get(lower) ?? { name, values: [] };
    entry.values.push(req.rawHeaders[index + 1] ?? '');
    grouped.set(lower, entry);
  }
  // Admitted credentials replace every client header of the same name, whatever its case.
  for (const [lower, value] of injected) {
    grouped.set(lower, { name: INJECTABLE_HEADERS.get(lower) ?? lower, values: [value] });
  }
  const entries: [string, string | string[]][] = [['host', hostHeader]];
  for (const { name, values } of grouped.values()) {
    entries.push([name, values.length === 1 ? (values[0] ?? '') : values]);
  }
  // Exactly one framing header always accompanies a body. A client naming Content-Length in its
  // Connection header must not get the body forwarded unframed, where the target would parse it
  // as a second request that admission never saw.
  const declared = declaredLength(req);
  // A body that was read for inspection is sent with its exact length.
  if (bufferedLength !== undefined) entries.push(['content-length', String(bufferedLength)]);
  else if (req.headers['transfer-encoding'] !== undefined)
    entries.push(['transfer-encoding', 'chunked']);
  else if (declared !== null) entries.push(['content-length', String(declared)]);
  // Every client name here is an HTTP token. fromEntries defines own properties, so a header
  // named `__proto__` stays an ordinary header.
  return Object.fromEntries(entries);
}

/**
 * The headers of a target's response that go back to the tool. The names come from the target.
 * Only HTTP tokens are relayed, as a flat list of name and value for the HTTP writer; a name is
 * never used as an object key.
 */
function downstreamHeaders(response: IncomingMessage): string[] {
  const drop = hopByHop(response);
  // Only the proxy may set its marker, so a target cannot imitate a proxy verdict.
  drop.add(MARKER_HEADER);
  const headers: string[] = [];
  for (let index = 0; index + 1 < response.rawHeaders.length; index += 2) {
    const name = response.rawHeaders[index] ?? '';
    if (!relayableHeaderName(name) || drop.has(name.toLowerCase())) continue;
    headers.push(name, response.rawHeaders[index + 1] ?? '');
  }
  return headers;
}

/** Builds the URL a request names, or null when the target form is not accepted here. */
function requestUrl(raw: string, tunnel: Tunnel | undefined): URL | null {
  try {
    if (tunnel !== undefined) {
      // Inside a tunnel only origin-form is valid, and the authority is the CONNECT one.
      if (!raw.startsWith('/')) return null;
      const url = new URL(`${tunnel.origin}${raw}`);
      if (url.origin !== tunnel.origin) return null;
      url.hash = '';
      return url;
    }
    if (raw.slice(0, 7).toLowerCase() !== 'http://') return null;
    const url = new URL(raw);
    if (url.protocol !== 'http:' || url.hostname === '') return null;
    url.hash = '';
    return url;
  } catch {
    return null;
  }
}

function targetOf(url: URL): Target | null {
  const secure = url.protocol === 'https:';
  const unbracketed = url.hostname.replace(/^\[|\]$/g, '');
  const host = unbracketed.endsWith('.') ? unbracketed.slice(0, -1) : unbracketed;
  const port = url.port === '' ? (secure ? 443 : 80) : Number(url.port);
  if (host === '' || !Number.isInteger(port) || port < 1 || port > 65_535) return null;
  return {
    href: url.href,
    secure,
    host,
    port,
    hostHeader: url.host,
    path: `${url.pathname}${url.search}`,
  };
}

/** Parses a CONNECT authority into the https origin it stands for, or null when malformed. */
function connectOrigin(raw: string): { origin: string; host: string } | null {
  if (raw.length === 0 || raw.length > MAX_AUTHORITY_CHARS) return null;
  const colon = raw.lastIndexOf(':');
  if (colon <= 0) return null;
  const portText = raw.slice(colon + 1);
  if (!/^[0-9]{1,5}$/.test(portText)) return null;
  const port = Number(portText);
  if (port < 1 || port > 65_535) return null;
  const hostText = raw.slice(0, colon);
  const bracketed = hostText.startsWith('[') && hostText.endsWith(']');
  if (bracketed ? isIP(hostText.slice(1, -1)) !== 6 : !/^[A-Za-z0-9.-]{1,253}$/.test(hostText)) {
    return null;
  }
  try {
    const url = new URL(`https://${hostText}:${port}`);
    if (url.username !== '' || url.password !== '' || url.pathname !== '/') return null;
    if (url.search !== '' || url.hash !== '' || url.hostname === '') return null;
    return { origin: url.origin, host: url.hostname };
  } catch {
    return null;
  }
}

/**
 * Validates the addresses admission returned. Node skips `lookup` for an IP-literal host, so a
 * literal is only accepted when it is itself one of the pinned addresses.
 */
function pinnedAddresses(candidates: unknown, host: string): readonly LookupAddress[] | null {
  if (!Array.isArray(candidates)) return null;
  if (candidates.length === 0 || candidates.length > MAX_PINNED_ADDRESSES) return null;
  const addresses: LookupAddress[] = [];
  for (const candidate of candidates as readonly unknown[]) {
    if (typeof candidate !== 'object' || candidate === null) return null;
    const { address, family } = candidate as { address?: unknown; family?: unknown };
    if (typeof address !== 'string' || (family !== 4 && family !== 6)) return null;
    if (isIP(address) !== family) return null;
    addresses.push({ address, family });
  }
  const literal = isIP(host);
  if (literal === 0) return addresses;
  const kind = literal === 4 ? 'ipv4' : 'ipv6';
  const pinned = new BlockList();
  for (const entry of addresses) {
    if (entry.family === literal) pinned.addAddress(entry.address, kind);
  }
  return pinned.check(host, kind) ? addresses : null;
}

/**
 * Answers on a socket the HTTP server no longer drives, then closes it. Closing while the peer's
 * bytes are still unread makes the kernel reset the connection and can discard the reply, so the
 * socket lingers (discarding input) until the peer finishes or a short window passes.
 */
function rawReply(socket: Duplex, status: number, extraHeaders = ''): void {
  if (socket.destroyed || !socket.writable) {
    socket.destroy();
    return;
  }
  const body = `${REPLY_TEXT[status] ?? 'Egress proxy error.'}\n`;
  const head =
    `HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? 'Error'}\r\n${extraHeaders}` +
    `content-type: text/plain; charset=utf-8\r\ncontent-length: ${body.length}\r\n` +
    `cache-control: no-store\r\nconnection: close\r\n${MARKER_HEADER}: refused\r\n\r\n`;
  const timer = setTimeout(() => socket.destroy(), REPLY_LINGER_MS);
  timer.unref();
  socket.once('close', () => clearTimeout(timer));
  socket.once('end', () => socket.destroy());
  socket.end(`${head}${body}`);
  socket.resume();
}

/** One client request from arrival to its single receipt. */
class Exchange {
  private readonly startedAt = performance.now();
  private readonly method: string;
  private readonly hasBody: boolean;
  private origin = '';
  private path = '';
  private pathDigest = '';
  private urlDigest = '';
  private settled = false;
  private requestBytes = 0;
  private responseBytes = 0;
  private upstream: ClientRequest | undefined;
  private deadline: NodeJS.Timeout | undefined;
  /** The request body, read whole before admission so that it could be inspected. */
  private body: Buffer | undefined;

  constructor(
    private readonly proxy: ProxyContext,
    private readonly req: IncomingMessage,
    private readonly res: ServerResponse,
    private readonly tunnel: Tunnel | undefined
  ) {
    this.method = req.method ?? '';
    this.hasBody = req.headers['transfer-encoding'] !== undefined || (declaredLength(req) ?? 0) > 0;
    proxy.exchanges.add(this);
    res.on('close', () => this.abort('client closed'));
    res.on('error', () => this.abort('client closed'));
    req.on('error', () => this.abort('client closed'));
  }

  async run(): Promise<void> {
    const { req, tunnel, proxy } = this;
    if (tunnel === undefined && !proxy.authorized(req.headers['proxy-authorization'])) {
      // The target of an unauthenticated request is not recorded: it is not from our tool.
      this.refuse(407, 'proxy authentication required', {
        'proxy-authenticate': `Basic realm="${PROXY_USER}"`,
      });
      return;
    }
    const url = requestUrl(req.url ?? '', tunnel);
    if (url !== null) {
      this.origin = url.origin;
      this.path = url.pathname.slice(0, MAX_RECEIPT_PATH_CHARS);
      const digests = targetDigests(url);
      this.pathDigest = digests.path;
      this.urlDigest = digests.url;
    }
    if (!ALLOWED_METHODS.has(this.method)) {
      this.refuse(405, 'method not allowed', { allow: ALLOW_HEADER });
      return;
    }
    if (req.headers.upgrade !== undefined) {
      this.refuse(501, 'upgrade not supported');
      return;
    }
    const target = url === null ? null : targetOf(url);
    if (url === null || target === null) {
      this.refuse(400, 'request target not accepted');
      return;
    }
    if (url.username !== '' || url.password !== '') {
      this.refuse(400, 'userinfo not allowed');
      return;
    }

    // A parameter that a framework reads as the request method would make the target act on a
    // method nobody judged. Whatever encoding names it, such a request is not sent. The body is
    // read whole for this, whatever its declared type, and then forwarded as it was read.
    if (namesMethodOverride(url.search)) {
      this.refuse(403, 'method override not sent');
      return;
    }
    // Node keeps only the first of several Content-Type lines, and the target may read another
    // one. What this proxy checked would then not be what the target reads, so a request with
    // more than one is not sent.
    if (headerCount(req, 'content-type') > 1) {
      this.refuse(400, 'request body not accepted');
      return;
    }
    if (this.hasBody) {
      const encoding = (req.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
      // A body in a character set this proxy does not read (EBCDIC, UTF-7) would hide a name
      // from the search below while the target still reads it.
      const contentType = req.headers['content-type'] ?? '';
      const charsets = [...contentType.matchAll(CHARSET_PARAMETER)];
      if (
        (encoding !== 'identity' && encoding !== '') ||
        EXTENDED_CHARSET_PARAMETER.test(contentType) ||
        charsets.some((match) => !SEARCHABLE_CHARSETS.has((match[1] ?? '').toLowerCase()))
      ) {
        this.refuse(400, 'request body not accepted');
        return;
      }
      const body = await this.readBody();
      if (body === null) {
        // Too large (already answered) or the client left before finishing.
        this.abort('client closed');
        return;
      }
      // Read the bytes both ways: byte for byte, which also shows UTF-16 and overlong forms,
      // and as UTF-8, which shows full-width characters.
      if (
        namesMethodOverride(body.toString('latin1')) ||
        namesMethodOverride(body.toString('utf8'))
      ) {
        this.refuse(403, 'method override not sent');
        return;
      }
      this.body = body;
    }

    let admission: EgressAdmission;
    try {
      // Admission gets its own URL object; the request below is built from `target` only.
      admission = await proxy.admit({
        url: new URL(target.href),
        method: this.method,
        intercepted: tunnel !== undefined,
      });
    } catch {
      this.refuse(403, 'admission failed');
      return;
    }
    // The client may have left, or the proxy closed, while admission was pending.
    if (this.settled) return;
    if (proxy.closed()) {
      this.abort('proxy closed');
      return;
    }
    const verdict: unknown = admission;
    if (typeof verdict !== 'object' || verdict === null) {
      this.refuse(403, 'admission failed');
      return;
    }
    if (admission.allow !== true) {
      const reason: unknown = (verdict as { reason?: unknown }).reason;
      this.refuse(
        403,
        typeof reason === 'string' && reason !== ''
          ? reason.slice(0, MAX_RECEIPT_REASON_CHARS)
          : 'refused'
      );
      return;
    }
    const addresses = pinnedAddresses(admission.addresses, target.host);
    const injected = injectedHeaders(admission.headers, target.secure);
    if (addresses === null || injected === null) {
      this.refuse(403, 'admission failed');
      return;
    }
    this.forward(target, addresses, injected);
  }

  /** Reads the whole request body within the cap. Null when it was too large or cut short. */
  private readBody(): Promise<Buffer | null> {
    const { req, proxy } = this;
    return new Promise((resolve) => {
      const declared = declaredLength(req);
      if (declared !== null && declared > proxy.limits.maxRequestBodyBytes) {
        this.fail(413, 'request body too large');
        resolve(null);
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => {
        if (this.settled) return;
        if (this.requestBytes + chunk.length > proxy.limits.maxRequestBodyBytes) {
          this.fail(413, 'request body too large');
          resolve(null);
          return;
        }
        this.requestBytes += chunk.length;
        chunks.push(chunk);
      });
      req.on('end', () => resolve(this.settled ? null : Buffer.concat(chunks)));
      req.on('close', () => {
        if (!req.complete) resolve(null);
      });
    });
  }

  /** Ends the exchange without a reply, for a vanished client or a closing proxy. */
  abort(reason: NoReplyReason): void {
    if (!this.settle('failed', null, reason)) return;
    this.upstream?.destroy();
    if (!this.res.writableFinished) this.res.destroy();
  }

  private forward(
    target: Target,
    addresses: readonly LookupAddress[],
    injected: ReadonlyMap<string, string>
  ): void {
    const { req, proxy } = this;
    const declared = declaredLength(req);
    if (declared !== null && declared > proxy.limits.maxRequestBodyBytes) {
      this.fail(413, 'request body too large');
      return;
    }
    const options: https.RequestOptions & { secureContext?: tls.SecureContext } = {
      hostname: target.host,
      port: target.port,
      method: this.method,
      path: target.path,
      headers: upstreamHeaders(req, target.hostHeader, injected, this.body?.length),
      lookup: pinnedLookup(addresses),
      agent: false,
      setHost: false,
      maxHeaderSize: MAX_HEADER_BYTES,
      insecureHTTPParser: false,
    };
    if (target.secure) {
      options.rejectUnauthorized = true;
      if (isIP(target.host) === 0) options.servername = target.host;
      if (proxy.upstreamContext !== undefined) options.secureContext = proxy.upstreamContext;
    }
    let upstream: ClientRequest;
    try {
      upstream = target.secure ? https.request(options) : http.request(options);
    } catch {
      this.fail(502, 'upstream request failed');
      return;
    }
    this.upstream = upstream;
    // Socket timeouts reset on every byte, so one total deadline bounds the whole exchange.
    this.deadline = setTimeout(
      () => this.fail(502, 'upstream timeout'),
      proxy.limits.requestTimeoutMs
    );
    this.deadline.unref();
    upstream.on('error', () => this.fail(502, 'upstream request failed'));
    upstream.on('response', (response) => this.relay(response));
    if (!this.hasBody) {
      upstream.end();
      return;
    }
    upstream.end(this.body);
  }

  private relay(response: IncomingMessage): void {
    const { req, res, proxy } = this;
    response.on('error', () => this.fail(502, 'upstream response failed'));
    if (this.settled) {
      response.destroy();
      return;
    }
    const status = response.statusCode ?? 0;
    if (!Number.isInteger(status) || status < 200 || status > 999) {
      this.fail(502, 'upstream response invalid');
      return;
    }
    const bodiless = this.method === 'HEAD' || status === 204 || status === 304;
    const declared = declaredLength(response);
    if (!bodiless && declared !== null && declared > proxy.limits.maxResponseBodyBytes) {
      this.fail(502, 'response body too large');
      return;
    }
    try {
      // Relay as received: no proxy-added Date, and no redirect is ever followed.
      res.sendDate = false;
      res.writeHead(status, downstreamHeaders(response));
    } catch {
      this.fail(502, 'upstream response invalid');
      return;
    }
    response.on('data', (chunk: Buffer) => {
      if (this.settled) return;
      if (this.responseBytes + chunk.length > proxy.limits.maxResponseBodyBytes) {
        this.fail(502, 'response body too large');
        return;
      }
      this.responseBytes += chunk.length;
      if (!res.write(chunk)) {
        response.pause();
        res.once('drain', () => response.resume());
      }
    });
    response.on('end', () => {
      // The receipt is recorded before the client can observe the end of the response.
      if (!this.settle('forwarded', status)) return;
      const unread = !req.complete;
      if (unread) this.upstream?.destroy();
      res.end(() => {
        // An early upstream answer leaves request body unread: do not keep reading it.
        if (unread) req.socket.destroy();
      });
    });
  }

  private refuse(status: number, reason: string, headers: Record<string, string> = {}): void {
    if (this.settle('refused', null, reason)) this.reply(status, 'refused', headers);
  }

  private fail(status: number, reason: string): void {
    if (!this.settle('failed', null, reason)) return;
    this.upstream?.destroy();
    if (this.res.headersSent) {
      // Part of the upstream response is already on the wire: cut it off visibly.
      this.res.destroy();
      return;
    }
    this.reply(status, 'failed');
  }

  private reply(status: number, marker: Outcome, headers: Record<string, string> = {}): void {
    const { req, res } = this;
    const body = `${REPLY_TEXT[status] ?? 'Egress proxy error.'}\n`;
    // An unread request body cannot be skipped reliably, so that connection is not reused.
    const close = this.hasBody && !req.complete;
    try {
      res.writeHead(status, {
        'content-type': 'text/plain; charset=utf-8',
        'content-length': Buffer.byteLength(body),
        'cache-control': 'no-store',
        [MARKER_HEADER]: marker,
        ...(close ? { connection: 'close' } : {}),
        ...headers,
      });
      res.end(body);
    } catch {
      res.destroy();
      return;
    }
    if (close) req.resume();
  }

  /** Records the single receipt for this exchange. Returns false when one was already recorded. */
  private settle(outcome: Outcome, status: number | null, reason?: string): boolean {
    if (this.settled) return false;
    this.settled = true;
    clearTimeout(this.deadline);
    this.proxy.exchanges.delete(this);
    this.proxy.record({
      method: this.method,
      origin: this.origin,
      path: this.path,
      path_sha256: this.pathDigest,
      url_sha256: this.urlDigest,
      status,
      outcome,
      ...(reason === undefined ? {} : { reason }),
      request_bytes: this.requestBytes,
      response_bytes: this.responseBytes,
      duration_ms: Math.max(0, Math.round(performance.now() - this.startedAt)),
    });
    return true;
  }
}

/**
 * Starts the per-job egress proxy on a loopback ephemeral port. It stops, and destroys every client
 * and upstream socket, when `signal` aborts or `close()` is called.
 */
export async function startEgressProxy(options: EgressProxyOptions): Promise<EgressProxy> {
  if (typeof options.token !== 'string' || !/^[A-Za-z0-9._~-]{16,256}$/.test(options.token)) {
    throw new Error('egress proxy token must be 16 to 256 URL-safe characters');
  }
  if (options.signal.aborted) throw new Error('egress proxy was aborted before it started');
  const limits: Limits = {
    requestTimeoutMs: positiveInteger(options.requestTimeoutMs, DEFAULT_REQUEST_TIMEOUT_MS),
    maxRequestBodyBytes: positiveInteger(
      options.maxRequestBodyBytes,
      DEFAULT_MAX_REQUEST_BODY_BYTES
    ),
    maxResponseBodyBytes: positiveInteger(
      options.maxResponseBodyBytes,
      DEFAULT_MAX_RESPONSE_BODY_BYTES
    ),
    maxSockets: positiveInteger(options.maxSockets, DEFAULT_MAX_SOCKETS),
  };
  const headersTimeoutMs = Math.min(MAX_HEADERS_TIMEOUT_MS, limits.requestTimeoutMs);
  const authority = createEgressAuthority();
  const expectedCredential = sha256(`${PROXY_USER}:${options.token}`);
  const counters = { forwarded: 0, refused: 0, failed: 0 };
  const clients = new Set<Socket>();
  const tunnelSockets = new Set<Duplex>();
  const tunnels = new WeakMap<Duplex, Tunnel>();
  const turnedAway = new Set<Duplex>();
  const inFlight = new WeakMap<Duplex, number>();
  const exchanges = new Set<Exchange>();
  let closed = false;
  let closing: Promise<void> | undefined;

  const record = (receipt: EgressReceipt): void => {
    counters[receipt.outcome] += 1;
    try {
      const returned: unknown = options.onReceipt?.(receipt);
      if (returned instanceof Promise) returned.catch(() => undefined);
    } catch {
      // A failing observer must never change what the proxy does with the request.
    }
  };
  // Refusals that happen before a request target is accepted carry no origin or path.
  const recordRefusal = (method: string, reason: string): void => {
    record({
      method,
      origin: '',
      path: '',
      path_sha256: '',
      url_sha256: '',
      status: null,
      outcome: 'refused',
      reason,
      request_bytes: 0,
      response_bytes: 0,
      duration_ms: 0,
    });
  };
  const context: ProxyContext = {
    limits,
    admit: options.admit,
    // `ca` replaces Node's defaults, so the extra root is appended to them explicitly.
    upstreamContext:
      options.upstreamCa === undefined
        ? undefined
        : tls.createSecureContext({
            ca: [...tls.getCACertificates('default'), options.upstreamCa],
          }),
    exchanges,
    closed: () => closed,
    authorized: (header) => {
      // Both sides are hashed first so the comparison is constant-time at one fixed length.
      const space = header?.indexOf(' ') ?? -1;
      const scheme = header?.slice(0, Math.max(space, 0)).toLowerCase() ?? '';
      const presented = Buffer.from(header?.slice(space + 1).trim() ?? '', 'base64');
      return timingSafeEqual(sha256(presented), expectedCredential) && scheme === 'basic';
    },
    record,
  };

  const server = http.createServer({
    maxHeaderSize: MAX_HEADER_BYTES,
    // Slow clients cannot pin a socket: headers and the whole request are both time-boxed.
    headersTimeout: headersTimeoutMs,
    requestTimeout: headersTimeoutMs + limits.requestTimeoutMs,
    keepAliveTimeout: KEEP_ALIVE_TIMEOUT_MS,
    connectionsCheckingInterval: Math.max(50, Math.min(1_000, Math.floor(headersTimeoutMs / 4))),
    insecureHTTPParser: false,
    requireHostHeader: true,
  });

  server.on('connection', (socket) => {
    // Intercepted TLS streams are injected below and ride on an already counted client socket.
    if (tunnels.has(socket)) return;
    if (closed) {
      socket.destroy();
      return;
    }
    if (clients.size >= limits.maxSockets) {
      // No request has been read yet, so the refusal is recorded without a method.
      recordRefusal('', EGRESS_TURNED_AWAY);
      // Lingering replies are bounded too, so a flood cannot hold sockets through them.
      if (turnedAway.size >= limits.maxSockets) {
        socket.destroy();
        return;
      }
      turnedAway.add(socket);
      socket.once('close', () => turnedAway.delete(socket));
      rawReply(socket, 503);
      return;
    }
    clients.add(socket);
    socket.once('close', () => clients.delete(socket));
  });

  server.on('request', (req, res) => {
    const socket = req.socket;
    if (closed) {
      socket.destroy();
      return;
    }
    // A turned-away socket already has its 503 on the wire; whatever it sent is discarded.
    if (turnedAway.has(socket)) return;
    inFlight.set(socket, (inFlight.get(socket) ?? 0) + 1);
    res.once('close', () => inFlight.set(socket, (inFlight.get(socket) ?? 1) - 1));
    const exchange = new Exchange(context, req, res, tunnels.get(socket));
    // run() settles every path itself; this guard only keeps a bug from becoming a rejection.
    exchange.run().catch(() => exchange.abort('proxy error'));
  });

  server.on('clientError', (error: NodeJS.ErrnoException, socket) => {
    // Unparseable input is not an exchange: answer with fixed text when nothing is mid-flight.
    if ((inFlight.get(socket) ?? 0) > 0 || error.code === 'ECONNRESET') {
      socket.destroy();
      return;
    }
    const status =
      error.code === 'HPE_HEADER_OVERFLOW'
        ? 431
        : error.code === 'ERR_HTTP_REQUEST_TIMEOUT'
          ? 408
          : 400;
    rawReply(socket, status);
  });

  server.on('connect', (req, socket: Duplex, head: Buffer) => {
    socket.on('error', () => socket.destroy());
    if (closed) {
      socket.destroy();
      return;
    }
    if (turnedAway.has(socket)) return;
    if (tunnels.has(socket)) {
      recordRefusal('CONNECT', 'method not allowed');
      rawReply(socket, 405, `allow: ${ALLOW_HEADER}\r\n`);
      return;
    }
    if (!context.authorized(req.headers['proxy-authorization'])) {
      recordRefusal('CONNECT', 'proxy authentication required');
      rawReply(socket, 407, `proxy-authenticate: Basic realm="${PROXY_USER}"\r\n`);
      return;
    }
    const parsed = connectOrigin(req.url ?? '');
    let leaf: { keyPem: string; certPem: string };
    try {
      if (parsed === null) throw new Error('invalid authority');
      // Issue before answering so a host the authority will not name never gets a 200.
      leaf = authority.issue(parsed.host);
    } catch {
      recordRefusal('CONNECT', 'request target not accepted');
      rawReply(socket, 400);
      return;
    }
    const tunnel: Tunnel = { origin: parsed.origin };
    // Never a blind tunnel: TLS is terminated here and each inner request is admitted on its own.
    const terminator = tls.createServer({
      key: leaf.keyPem,
      cert: leaf.certPem,
      ALPNProtocols: ['http/1.1'],
      minVersion: 'TLSv1.2',
      handshakeTimeout: headersTimeoutMs,
    });
    terminator.on('tlsClientError', (_error, tlsSocket) => {
      tlsSocket.destroy();
      socket.destroy();
    });
    terminator.on('secureConnection', (tlsSocket) => {
      tlsSocket.on('error', () => tlsSocket.destroy());
      if (closed) {
        tlsSocket.destroy();
        return;
      }
      tunnels.set(tlsSocket, tunnel);
      tunnelSockets.add(tlsSocket);
      tlsSocket.once('close', () => {
        tunnelSockets.delete(tlsSocket);
        socket.destroy();
      });
      server.emit('connection', tlsSocket);
    });
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n', () => {
      if (closed || socket.destroyed) {
        socket.destroy();
        return;
      }
      // Bytes the client sent right behind its CONNECT belong to the TLS handshake.
      if (head.length > 0) socket.unshift(head);
      terminator.emit('connection', socket);
    });
  });

  const close = (): Promise<void> => {
    if (closing !== undefined) return closing;
    closed = true;
    options.signal.removeEventListener('abort', onAbort);
    closing = new Promise<void>((resolve) => {
      server.close(() => resolve());
      for (const exchange of [...exchanges]) exchange.abort('proxy closed');
      for (const socket of [...tunnelSockets, ...clients, ...turnedAway]) socket.destroy();
      server.closeAllConnections();
    });
    return closing;
  };
  function onAbort(): void {
    void close();
  }

  await new Promise<void>((resolve, reject) => {
    const onError = (): void => reject(new Error('egress proxy could not listen on loopback'));
    server.once('error', onError);
    server.listen({ host: LISTEN_HOST, port: 0, exclusive: true }, () => {
      server.off('error', onError);
      resolve();
    });
  });
  server.on('error', () => undefined);
  const { port } = server.address() as AddressInfo;
  options.signal.addEventListener('abort', onAbort, { once: true });
  if (options.signal.aborted) {
    await close();
    throw new Error('egress proxy was aborted before it started');
  }

  return {
    port,
    url: `http://${PROXY_USER}:${options.token}@${LISTEN_HOST}:${port}`,
    caCertPem: authority.certPem,
    stats: () => ({ ...counters }),
    close,
  };
}
