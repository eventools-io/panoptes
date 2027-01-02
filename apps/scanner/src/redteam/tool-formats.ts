// Argument vectors and output parsers for the bundled crawling and template tools.
//
// Pure and side-effect free, so the packaged-binary compatibility check can run the same code
// against a new upstream release. Tool output is untrusted: every stored field is bounded, URLs
// lose their credentials and query strings, and nothing here is executed or followed. A URL is
// read whole and the path of a crawled endpoint is kept whole: a cut path names another
// endpoint. The size of one output line bounds both.

import { createHash } from 'node:crypto';
import { isMethodOverrideName, type RedteamTemplateProfile } from '@panoptes/core';

/** Template directories, relative to the bundled snapshot root, that each profile runs. */
export const TEMPLATE_PROFILE_DIRECTORIES: Readonly<Record<RedteamTemplateProfile, string>> = {
  exposures: 'http/exposures',
  misconfiguration: 'http/misconfiguration',
  'exposed-panels': 'http/exposed-panels',
  technologies: 'http/technologies',
  cves: 'http/cves',
  vulnerabilities: 'http/vulnerabilities',
  'default-logins': 'http/default-logins',
  dast: 'dast',
};

/** Tags that no run includes: they exhaust a target, guess credentials at volume or leave it. */
export const TEMPLATE_EXCLUDED_TAGS = ['dos', 'bruteforce', 'local', 'txt-service'] as const;
/** Excluded as well unless the run opted in to write methods. */
export const TEMPLATE_INTRUSIVE_TAGS = ['intrusive'] as const;

const MAX_LINE_CHARS = 1_000_000;
const STATIC_FILE =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm|mp3|pdf)$/i;

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** An anchored pattern that admits one origin only, whatever port the tool would add. */
export function originScopePattern(origin: string): string {
  const url = new URL(origin);
  const secure = url.protocol === 'https:';
  const port = url.port === '' ? `(:${secure ? '443' : '80'})?` : `:${url.port}`;
  return `^${escapeRegex(`${url.protocol}//${url.hostname}`)}${port}(/|$)`;
}

/** The content of the katana configuration file for one run. */
export function katanaConfig(proxyUrl: string): string {
  const url = new URL(proxyUrl);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1')
    throw new Error('the crawl proxy must be the loopback proxy of this run');
  return `proxy: ${JSON.stringify(proxyUrl)}\n`;
}

export interface KatanaArgsOptions {
  readonly listFile: string;
  /** A private file written with `katanaConfig`, so the proxy credential stays off the argument list. */
  readonly configFile: string;
  readonly origins: readonly string[];
  readonly depth: number;
  readonly maxPages: number;
  readonly durationSeconds: number;
  readonly rate: number;
}

/**
 * A crawl that reads pages and never acts on them: no automatic form filling, no headless
 * browser, no secret validation, and a scope pattern per origin because the tool's own scope
 * ignores ports.
 */
export function katanaArgs(options: KatanaArgsOptions): string[] {
  const args = ['-list', options.listFile, '-config', options.configFile];
  for (const origin of options.origins) args.push('-cs', originScopePattern(origin));
  args.push(
    '-fs',
    'fqdn',
    '-d',
    String(options.depth),
    '-mdp',
    String(options.maxPages),
    '-ct',
    `${options.durationSeconds}s`,
    '-c',
    '5',
    '-p',
    '1',
    '-rl',
    String(options.rate),
    '-timeout',
    '10',
    '-retry',
    '1',
    '-fx',
    '-jc',
    '-kf',
    'all',
    '-duf',
    '-j',
    '-silent',
    '-nc',
    '-duc',
    '-ob',
    '-or'
  );
  return args;
}

export interface ToolEndpoint {
  readonly method: 'GET' | 'POST';
  readonly origin: string;
  /** Path only, and the whole path. A caller that stores it drops a path that is too long. */
  readonly path: string;
  readonly params: readonly { name: string; in: 'query' | 'form'; value: string }[];
}

export interface ToolParse<T> {
  readonly items: readonly T[];
  readonly lines: number;
  readonly malformed: number;
  readonly truncated: boolean;
}

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function text(value: unknown, max: number): string | null {
  return typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null;
}

/** The URL a tool reported, whole, without its credentials and its fragment. */
function cleanUrl(value: unknown): URL | null {
  if (typeof value !== 'string' || value.length === 0) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  url.username = '';
  url.password = '';
  url.hash = '';
  return url;
}

function validName(name: string): boolean {
  return (
    name.length > 0 &&
    name.length <= 200 &&
    name.trim().length > 0 &&
    !name.includes('\0') &&
    !isMethodOverrideName(name)
  );
}

function endpointKey(entry: ToolEndpoint): string {
  return `${entry.method} ${entry.origin}${entry.path} ${entry.params
    .map((param) => `${param.in}:${param.name}`)
    .sort()
    .join(',')}`;
}

function jsonLines(stdout: string): { values: unknown[]; lines: number; malformed: number } {
  const values: unknown[] = [];
  let lines = 0;
  let malformed = 0;
  for (const line of stdout.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    lines += 1;
    if (trimmed.length > MAX_LINE_CHARS || !trimmed.startsWith('{')) {
      malformed += 1;
      continue;
    }
    try {
      values.push(JSON.parse(trimmed) as unknown);
    } catch {
      malformed += 1;
    }
  }
  return { values, lines, malformed };
}

/** Endpoints and forms from a katana JSONL stream. Static files without parameters are left out. */
export function parseKatanaOutput(stdout: string, limit = 2000): ToolParse<ToolEndpoint> {
  const parsed = jsonLines(stdout);
  const found = new Map<string, ToolEndpoint>();
  let truncated = false;
  const add = (entry: ToolEndpoint): void => {
    if (entry.params.length === 0 && STATIC_FILE.test(entry.path)) return;
    const key = endpointKey(entry);
    if (found.has(key)) return;
    if (found.size >= limit) {
      truncated = true;
      return;
    }
    found.set(key, entry);
  };
  for (const value of parsed.values) {
    const line = record(value);
    const request = record(line?.request);
    const url = cleanUrl(request?.endpoint);
    const status = record(line?.response)?.status_code;
    // A page the target says does not exist is not an endpoint, however the crawler got there.
    const absent = status === 404 || status === 410;
    if (url !== null && !absent) {
      const method = text(request?.method, 10)?.toUpperCase() ?? 'GET';
      if (method === 'GET')
        add({
          method: 'GET',
          origin: url.origin,
          path: url.pathname,
          params: [...url.searchParams.entries()]
            .filter(([name]) => validName(name))
            .slice(0, 40)
            .map(([name, paramValue]) => ({
              name,
              in: 'query' as const,
              value: paramValue.slice(0, 200),
            })),
        });
    }
    const forms = record(line?.response)?.forms;
    if (!Array.isArray(forms)) continue;
    for (const raw of forms.slice(0, 50)) {
      const form = record(raw);
      const action = cleanUrl(form?.action);
      const method = text(form?.method, 10)?.toUpperCase() ?? 'GET';
      if (action === null || (method !== 'GET' && method !== 'POST')) continue;
      const names = Array.isArray(form?.parameters) ? form.parameters : [];
      add({
        method,
        origin: action.origin,
        path: action.pathname,
        params: names
          .filter((name): name is string => typeof name === 'string' && validName(name))
          .slice(0, 40)
          .map((name) => ({ name, in: method === 'POST' ? 'form' : 'query', value: '' })),
      });
    }
  }
  return {
    items: [...found.values()],
    lines: parsed.lines,
    malformed: parsed.malformed,
    truncated,
  };
}

export interface NucleiArgsOptions {
  readonly listFile: string;
  readonly templatesRoot: string;
  /** Template directories relative to the snapshot root, each inside a profile directory. */
  readonly directories: readonly string[];
  /** Fuzzing templates take parameterised URLs and run with `-dast`. */
  readonly dast: boolean;
  /** A file that holds the proxy URL, so its credential stays off the argument list. */
  readonly proxyFile: string;
  readonly rate: number;
  readonly includeIntrusive: boolean;
  /** Tags of check classes the engagement rules forbid. */
  readonly forbiddenTags?: readonly string[];
}

const PROFILE_ROOTS: readonly string[] = Object.values(TEMPLATE_PROFILE_DIRECTORIES);

function insideProfile(directory: string): boolean {
  if (!/^[A-Za-z0-9._/-]{1,300}$/.test(directory)) return false;
  if (directory.split('/').some((part) => part === '' || part === '.' || part === '..'))
    return false;
  return PROFILE_ROOTS.some((root) => directory === root || directory.startsWith(`${root}/`));
}

function excludedTags(options: NucleiArgsOptions): string[] {
  return [
    ...TEMPLATE_EXCLUDED_TAGS,
    ...(options.includeIntrusive ? [] : TEMPLATE_INTRUSIVE_TAGS),
    ...(options.forbiddenTags ?? []).filter((tag) => /^[a-z0-9-]{1,40}$/.test(tag)),
  ];
}

/**
 * HTTP templates only (other protocols would not pass the proxy), no out-of-band service, no
 * update check, no headless browser, no code templates, and raw requests and responses left out
 * of the output. Fuzzing is a run of its own because it takes parameterised URLs.
 */
export function nucleiActiveArgs(options: NucleiArgsOptions): string[] {
  if (options.directories.length === 0)
    throw new Error('a template run needs at least one template directory');
  if (!options.directories.every(insideProfile))
    throw new Error('a template directory is outside the bundled profiles');
  const fuzzing = options.directories.filter(
    (directory) => directory === 'dast' || directory.startsWith('dast/')
  ).length;
  if (options.dast ? fuzzing !== options.directories.length : fuzzing !== 0)
    throw new Error('fuzzing templates run on their own');
  const root = options.templatesRoot.replace(/\/+$/, '');
  const args = ['-l', options.listFile, '-ud', root];
  for (const directory of options.directories) args.push('-t', `${root}/${directory}`);
  args.push(
    '-pt',
    'http',
    '-etags',
    excludedTags(options).join(','),
    '-proxy',
    options.proxyFile,
    '-ni',
    '-duc',
    '-no-stdin',
    '-rl',
    String(options.rate),
    '-c',
    '10',
    '-bs',
    '5',
    '-timeout',
    '10',
    '-retries',
    '1',
    '-j',
    '-silent',
    '-nc',
    '-ot',
    '-or'
  );
  if (options.dast) args.push('-dast');
  return args;
}

export interface NucleiMatch {
  readonly template_id: string;
  readonly name: string;
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  readonly tags: readonly string[];
  readonly matcher: string | null;
  readonly origin: string;
  /** Path only; the query string of a match is dropped. */
  readonly path: string;
  /** SHA-256 (hex) of the origin and the whole pathname, as an egress receipt carries it. */
  readonly path_sha256: string;
  /**
   * SHA-256 (hex) of the origin, the pathname and the query string of each URL the tool
   * reported for this match, first seen first, at most `MAX_MATCH_URLS`. It identifies the
   * request of a match without keeping the query.
   */
  readonly url_sha256: readonly string[];
  readonly description: string | null;
  readonly remediation: string | null;
  readonly parameter: string | null;
  /** Where the fuzzed input is in the request, when the tool says so. */
  readonly position: NucleiPosition | null;
  /** The method of the request that matched, when the tool says so. */
  readonly method: string | null;
}

/** The parts of a request that a fuzzing template changes, as nuclei names them. */
export const NUCLEI_POSITIONS = ['query', 'path', 'header', 'cookie', 'body'] as const;
export type NucleiPosition = (typeof NUCLEI_POSITIONS)[number];

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const METHOD_TOKEN = /^[A-Z]{1,10}$/;
// nuclei writes the request of a match as a curl command that begins with its method.
const CURL_METHOD = /^curl -X '([A-Za-z]{1,10})' /;

function positionOf(value: unknown): NucleiPosition | null {
  if (typeof value !== 'string') return null;
  const lower = value.toLowerCase();
  return NUCLEI_POSITIONS.find((position) => position === lower) ?? null;
}

/**
 * The method of the request that matched. A fuzzing match names it; any other match carries
 * it only as the first argument of its curl command, and nothing else of that command is
 * read or kept.
 */
function methodOf(line: Record<string, unknown>): string | null {
  const fuzzed = line.fuzzing_method;
  if (typeof fuzzed === 'string') {
    const upper = fuzzed.toUpperCase();
    return METHOD_TOKEN.test(upper) ? upper : null;
  }
  const command = line['curl-command'];
  if (typeof command !== 'string') return null;
  return CURL_METHOD.exec(command.slice(0, 32))?.[1]?.toUpperCase() ?? null;
}
/** How many reported URLs one match keeps a digest of. */
export const MAX_MATCH_URLS = 8;

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function tagList(value: unknown): string[] {
  const raw = Array.isArray(value) ? value : typeof value === 'string' ? value.split(',') : [];
  return raw
    .filter((tag): tag is string => typeof tag === 'string')
    .map((tag) => tag.trim().toLowerCase().slice(0, 60))
    .filter((tag) => tag.length > 0)
    .slice(0, 30);
}

/** Matches from a nuclei JSONL stream, one per template, path, input and method. */
export function parseNucleiActiveOutput(stdout: string, limit = 500): ToolParse<NucleiMatch> {
  const parsed = jsonLines(stdout);
  const found = new Map<string, NucleiMatch & { url_sha256: string[] }>();
  let truncated = false;
  for (const value of parsed.values) {
    const line = record(value);
    const info = record(line?.info);
    const templateId = text(line?.['template-id'], 200);
    const url = cleanUrl(line?.['matched-at']) ?? cleanUrl(line?.url) ?? cleanUrl(line?.host);
    if (line === null || info === null || templateId === null || url === null) continue;
    if (line['matcher-status'] === false) continue;
    const severity = text(info.severity, 20)?.toLowerCase() ?? 'info';
    // The same two values as the egress proxy puts in a receipt for the request.
    const target = `${url.origin}${url.pathname}`;
    const urlDigest = sha256Hex(`${target}${url.search}`);
    const match = {
      template_id: templateId.replace(/[^A-Za-z0-9_.:-]/g, '_'),
      name: text(info.name, 300) ?? templateId,
      severity: (SEVERITIES.has(severity) ? severity : 'info') as NucleiMatch['severity'],
      tags: tagList(info.tags),
      matcher: text(line['matcher-name'], 200),
      origin: url.origin,
      path: url.pathname.slice(0, 2000),
      path_sha256: sha256Hex(target),
      url_sha256: [urlDigest],
      description: text(info.description, 4000),
      remediation: text(info.remediation, 4000),
      parameter: text(line.fuzzing_parameter, 200),
      position: positionOf(line.fuzzing_position),
      method: methodOf(line),
    };
    const key = JSON.stringify([
      match.template_id,
      match.origin,
      match.path,
      match.parameter,
      match.position,
      match.method,
    ]);
    const known = found.get(key);
    if (known !== undefined) {
      // The same match with another payload: one match, and one more request that may prove it.
      if (known.url_sha256.length < MAX_MATCH_URLS && !known.url_sha256.includes(urlDigest))
        known.url_sha256.push(urlDigest);
      continue;
    }
    if (found.size >= limit) {
      truncated = true;
      continue;
    }
    found.set(key, match);
  }
  return {
    items: [...found.values()],
    lines: parsed.lines,
    malformed: parsed.malformed,
    truncated,
  };
}
