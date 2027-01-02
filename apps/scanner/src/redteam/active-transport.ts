// The HTTP client of active checks. It sends one admitted request to pre-validated addresses,
// never follows a redirect, and returns a bounded, decoded body for the proof predicates.

import { createHash } from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import http, { type IncomingMessage } from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { REDTEAM_ACTIVE_LIMITS, type RedteamHttpMethod } from '@panoptes/core';
import { pinnedLookup } from '../net.js';

/** Response headers the proof predicates and the evidence record read. Nothing else is kept. */
export const ACTIVE_RESPONSE_HEADERS = [
  'content-type',
  'location',
  'www-authenticate',
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'content-security-policy',
  'x-content-type-options',
] as const;

/** Request headers a probe may add. */
const REQUEST_HEADERS: ReadonlySet<string> = new Set(['origin']);
const MAX_HEADER_BYTES = 32 * 1024;
const MAX_REQUEST_BODY_BYTES = 256 * 1024;
const USER_AGENT = 'panoptes-redteam/1 (authorized active check)';

export interface ActiveRequestOptions {
  readonly url: URL;
  readonly addresses: readonly LookupAddress[];
  readonly method: RedteamHttpMethod;
  readonly authorization?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
  readonly contentType?: string;
  readonly signal: AbortSignal;
  readonly timeoutMs: number;
  /** An additional trust root. Tests use it for a synthetic HTTPS target. */
  readonly ca?: string | Buffer;
}

export interface ActiveResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly truncated: boolean;
  readonly body_bytes: number;
  readonly body_sha256: string;
  /**
   * True when the target sent the body in a content encoding although the request asked for
   * none. The body is then not text that a proof predicate can read.
   */
  readonly undecoded?: boolean;
}

export type ActiveRequest = (options: ActiveRequestOptions) => Promise<ActiveResponse>;

function bareHost(hostname: string): string {
  return hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

export const activeRequest: ActiveRequest = async (options) => {
  const secure = options.url.protocol === 'https:';
  if (!secure && options.authorization !== undefined)
    throw new Error('Credentialed requests require HTTPS.');
  const body = options.body === undefined ? undefined : Buffer.from(options.body, 'utf8');
  if (body !== undefined && body.byteLength > MAX_REQUEST_BODY_BYTES)
    throw new Error('The request body is too large.');
  const host = bareHost(options.url.hostname);
  const headers: Record<string, string> = {
    host: options.url.host,
    'user-agent': USER_AGENT,
    accept: '*/*',
    'accept-encoding': 'identity',
  };
  for (const [name, value] of Object.entries(options.headers ?? {})) {
    const lower = name.toLowerCase();
    if (!REQUEST_HEADERS.has(lower) || /[\r\n\0]/.test(value) || value.length > 2000)
      throw new Error('The request header is not allowed.');
    headers[lower] = value;
  }
  if (options.contentType !== undefined) headers['content-type'] = options.contentType;
  if (body !== undefined) headers['content-length'] = String(body.byteLength);
  if (options.authorization !== undefined) headers.authorization = options.authorization;
  const maxBytes = REDTEAM_ACTIVE_LIMITS.maxBodyChars;
  return new Promise<ActiveResponse>((resolve, reject) => {
    let settled = false;
    const finish = (response: ActiveResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      resolve(response);
    };
    const fail = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      // A transport error can quote the URL or a header. Callers get one fixed message.
      reject(new Error('The active request failed.'));
    };
    const common = {
      hostname: host,
      port: options.url.port === '' ? (secure ? 443 : 80) : Number(options.url.port),
      path: `${options.url.pathname}${options.url.search}`,
      method: options.method,
      headers,
      lookup: pinnedLookup(options.addresses),
      signal: options.signal,
      timeout: options.timeoutMs,
      agent: false as const,
      maxHeaderSize: MAX_HEADER_BYTES,
      ...(secure && isIP(host) === 0 ? { servername: host } : {}),
    };
    const collect = (response: IncomingMessage): void => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      let truncated = false;
      const selected: Record<string, string> = {};
      for (const name of ACTIVE_RESPONSE_HEADERS) {
        const value = response.headers[name];
        if (typeof value === 'string') selected[name] = value.slice(0, 2000);
      }
      const encoding = String(response.headers['content-encoding'] ?? '')
        .trim()
        .toLowerCase();
      const undecoded = encoding !== '' && encoding !== 'identity';
      const done = (): void => {
        const raw = Buffer.concat(chunks, bytes);
        finish({
          status: response.statusCode ?? 0,
          headers: selected,
          body: new TextDecoder('utf-8', { fatal: false }).decode(raw),
          truncated,
          body_bytes: raw.byteLength,
          body_sha256: createHash('sha256').update(raw).digest('hex'),
          ...(undecoded ? { undecoded } : {}),
        });
      };
      response.on('data', (chunk: Buffer) => {
        const remaining = maxBytes - bytes;
        if (chunk.length > remaining) truncated = true;
        if (remaining > 0) {
          const part = chunk.subarray(0, remaining);
          chunks.push(part);
          bytes += part.length;
        }
        if (bytes >= maxBytes && truncated) response.destroy();
      });
      response.on('end', done);
      response.on('close', done);
      response.on('error', fail);
    };
    const request = secure
      ? https.request(
          {
            ...common,
            rejectUnauthorized: true,
            ...(options.ca === undefined ? {} : { ca: options.ca }),
          },
          collect
        )
      : http.request(common, collect);
    request.on('timeout', () => request.destroy());
    request.on('error', fail);
    // A socket timeout restarts on every byte. The total deadline also bounds a slow stream.
    const deadline = setTimeout(() => request.destroy(), options.timeoutMs);
    request.end(body);
  });
};
