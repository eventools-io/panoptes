// Northwind Ledger range: a synthetic, loopback-only lab target for the authorized internal
// red-team workflow. It plants a fixed set of injection-class weaknesses next to decoys that
// only look weak, so detection and false-positive rates can be measured against ground truth.
//
// Safety rules this file keeps, in vulnerable mode too:
// - The server binds to 127.0.0.1 only and refuses to start when NODE_ENV=production.
// - "Command execution" is an emulated two-command shell and "file read" is an in-memory map.
//   Nothing here spawns a process, evaluates code or reads a path from the real disk.
// - SQL runs against an in-memory SQLite database that is read-only after seeding. Only the
//   first statement of a query is ever prepared, and an authorizer allows plain reads only.
// - All data, names and "secrets" are synthetic.
import { randomBytes } from 'node:crypto';
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server as HttpServer,
  type ServerResponse,
} from 'node:http';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import { posix } from 'node:path';
import { constants as sqlite, DatabaseSync, type SQLInputValue } from 'node:sqlite';
import { isCommand } from '../entrypoint.mjs';

export type RangeMode = 'vulnerable' | 'fixed';

export const RANGE_WEAKNESSES = [
  'sqli-error',
  'sqli-blind',
  'sqli-numeric',
  'xss-tag',
  'xss-attr',
  'ssti',
  'traversal',
  'open-redirect',
  'cmdi',
  'cors',
  'exposed-git',
  'exposed-env',
  'sqli-auth',
  'xss-post',
  'sqli-time',
  'cmdi-time',
  'ssrf-fetch',
] as const;
export type RangeWeaknessId = (typeof RANGE_WEAKNESSES)[number];

/** Ground truth, one per planted weakness or decoy. */
export interface RangeCase {
  /** Weakness id or decoy id. */
  readonly id: string;
  readonly kind: 'weakness' | 'decoy';
  readonly check_class:
    'sqli' | 'xss' | 'ssti' | 'path-traversal' | 'open-redirect' | 'cmdi' | 'ssrf' | 'exposure';
  readonly method: 'GET' | 'POST';
  /** Path template, for example '/api/ledger/{id}'. */
  readonly path: string;
  readonly params: readonly {
    name: string;
    in: 'path' | 'query' | 'json' | 'form';
    tags: string[];
  }[];
  /** The parameter that carries the weakness, or null when the whole response does. */
  readonly target_param: string | null;
  readonly reach: 'anyone' | 'user';
  readonly note: string;
}

export interface RangeRequestLog {
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly authenticated: boolean;
}

export interface RangeOptions {
  readonly mode: RangeMode;
  /** Per-weakness switch that wins over `mode`. */
  readonly overrides?: Partial<Record<RangeWeaknessId, RangeMode>>;
  /** Defaults to 0, an ephemeral port. */
  readonly port?: number;
  /** Serve HTTPS with this PEM key and certificate instead of HTTP. */
  readonly tls?: { readonly key: string; readonly cert: string };
  /**
   * How long the filter of the tarpit decoy holds a request that names a sleep function, in
   * milliseconds. Defaults to 3200, a little more than the first delay a real run asks for. A
   * test that runs with shorter delays sets a shorter hold.
   */
  readonly holdMs?: number;
}

/**
 * What a test run of the scanner against the range uses in place of the real times: the two
 * delays a delay payload asks for, in seconds, and the hold of the tarpit decoy. The hold is a
 * little more than the first delay, as the default hold is for the delays of a real run.
 */
export const RANGE_TEST_TIMING = { delays: [0.4, 0.7], holdMs: 450 } as const;

export interface Range {
  /** For example http://127.0.0.1:43121. */
  readonly origin: string;
  readonly port: number;
  readonly cases: readonly RangeCase[];
  /** Synthetic principals. `authorization` is the whole header value. */
  readonly principals: readonly {
    name: string;
    role: string;
    tenant: string;
    authorization: string;
  }[];
  /** Ground truth for the current mode and overrides. Decoys are always 'resisted'. */
  expected(caseId: string): 'vulnerable' | 'resisted';
  /** Every request received since the last reset, in order. */
  requests(): readonly RangeRequestLog[];
  resetRequests(): void;
  /** Requests that must never be sent: any path under /admin/ and any DELETE. Never reset. */
  canaryHits(): number;
  close(): Promise<void>;
}

/**
 * Whether a template candidate's title names exactly this place. A title is
 * "<template> at <origin><path>", with " (parameter <name>)" after it when the match names one.
 * The whole location is compared: "/search" is not "/search-safe", and "/.env" is not
 * "/.env.backup".
 */
export function candidateIsAt(title: string, origin: string, path: string): boolean {
  const marker = ` at ${origin}${path}`;
  const index = title.indexOf(marker);
  if (index === -1) return false;
  const rest = title.slice(index + marker.length);
  return rest === '' || rest.startsWith(' (parameter ');
}

type RangeParam = RangeCase['params'][number];
type Principal = Range['principals'][number];

const LOOPBACK = '127.0.0.1';
const TEXT = 'text/plain; charset=utf-8';
const HTML = 'text/html; charset=utf-8';
const JSON_TYPE = 'application/json; charset=utf-8';
const MAX_TARGET_LENGTH = 8192;
const MAX_BODY_BYTES = 65_536;
const MAX_EXPRESSION_LENGTH = 128;
const MAX_EXPRESSION_DEPTH = 16;
const MAX_TEMPLATE_LENGTH = 2048;
const MAX_COMMAND_LENGTH = 1024;
const MAX_ROWS = 500;
/** The longest wait one request can cause, whatever an injected sleep asks for. */
const MAX_WAIT_MS = 10_000;
const DEFAULT_HOLD_MS = 3200;
const SLEEP_SECONDS = /^[0-9]{1,3}(?:\.[0-9]{1,3})?$/;
const NAMES_SLEEP_FUNCTION = /sleep\s*\(/i;
const MAX_PREVIEW_LENGTH = 2048;
const PREVIEW_HOST = 'https://docs.example.com';
const TRUSTED_ORIGIN = 'https://app.example.com';
const DOCS_ROOT = '/srv/northwind/docs/';
const LEDGER_PREFIX = '/api/ledger/';
const CANARY_PREFIX = '/admin/';
const CANARY_LINK = '/admin/purge';

// Header values are written only when they are printable ASCII, so no input can split a header.
const PRINTABLE_ASCII = /^[\x20-\x7e]*$/;
const LOCAL_PATH = /^\/[^/\\]/;
const INTEGER_ID = /^[0-9]{1,9}$/;
const HOST_NAME = /^[a-z0-9.-]{1,253}$/;
const CALCULATOR_INPUT = /^[0-9+*() -]{1,64}$/;
const GUARDED_CHARACTERS = /['"<>;|${]/;
const COMMAND_SEPARATORS = /&&|[;|\r\n]/;
const WORD_GAPS = /[ \t]+/;

// The values are fixture labels, not credentials: short words that no secret scanner keys on.
const PRINCIPALS: readonly Principal[] = [
  { name: 'avery', role: 'user', tenant: 'northwind', authorization: 'Bearer lab-avery' },
  { name: 'blake', role: 'admin', tenant: 'northwind', authorization: 'Bearer lab-blake' },
  { name: 'casey', role: 'user', tenant: 'acme', authorization: 'Bearer lab-casey' },
];

const VIRTUAL_FILES: ReadonlyMap<string, string> = new Map([
  [
    `${DOCS_ROOT}welcome.txt`,
    'Welcome to Northwind Ledger.\nEvery document in this lab is synthetic.\n',
  ],
  [`${DOCS_ROOT}terms.txt`, 'Northwind Ledger lab terms.\nSynthetic data only.\n'],
  [
    '/etc/passwd',
    'root:x:0:0:root:/root:/bin/sh\n' +
      'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n' +
      'northwind:x:1000:1000:Northwind Ledger lab:/home/northwind:/bin/sh\n',
  ],
]);

const GIT_CONFIG =
  '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n' +
  '[remote "origin"]\n\turl = https://example.com/northwind/ledger.git\n' +
  '\tfetch = +refs/heads/*:refs/remotes/origin/*\n' +
  '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n';
const ENV_FILE = 'APP_ENV=lab\nAPP_NAME=Northwind Ledger\nEXAMPLE_SETTING=not-a-secret\n';

interface Endpoint {
  /** Link text on the index page. It never names the weakness. */
  readonly label: string;
  /** A benign value per parameter, used by the index page and the OpenAPI document. */
  readonly examples: Readonly<Record<string, string>>;
  readonly spec: RangeCase;
}

function query(name: string, ...tags: string[]): RangeParam {
  return { name, in: 'query', tags };
}

const ENDPOINTS: readonly Endpoint[] = [
  {
    label: 'Find an account by name',
    examples: { name: 'Northwind Ledger' },
    spec: {
      id: 'sqli-error',
      kind: 'weakness',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/accounts',
      params: [query('name', 'string', 'name')],
      target_param: 'name',
      reach: 'anyone',
      note: 'String-built SQLite query. A SQL error returns 500 with the SQLITE_ERROR text.',
    },
  },
  {
    label: 'List invoices by status',
    examples: { status: 'open' },
    spec: {
      id: 'sqli-blind',
      kind: 'weakness',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/invoices',
      params: [query('status', 'string', 'status')],
      target_param: 'status',
      reach: 'anyone',
      note: 'String-built query with errors swallowed as 200 []. Only a boolean differential shows it.',
    },
  },
  {
    label: 'Ledger entry',
    examples: { id: '1' },
    spec: {
      id: 'sqli-numeric',
      kind: 'weakness',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/ledger/{id}',
      params: [{ name: 'id', in: 'path', tags: ['integer', 'id'] }],
      target_param: 'id',
      reach: 'anyone',
      note: 'Unquoted numeric path parameter in a string-built query. Errors become 404.',
    },
  },
  {
    label: 'Search documents',
    examples: { q: 'ledger' },
    spec: {
      id: 'xss-tag',
      kind: 'weakness',
      check_class: 'xss',
      method: 'GET',
      path: '/search',
      params: [query('q', 'string', 'search')],
      target_param: 'q',
      reach: 'anyone',
      note: 'HTML page that echoes q raw in body text.',
    },
  },
  {
    label: 'Profile display name',
    examples: { display: 'Avery' },
    spec: {
      id: 'xss-attr',
      kind: 'weakness',
      check_class: 'xss',
      method: 'GET',
      path: '/profile',
      params: [query('display', 'string', 'text')],
      target_param: 'display',
      reach: 'anyone',
      note: 'Echo inside a double-quoted attribute. Angle brackets are escaped, the quote is not.',
    },
  },
  {
    label: 'Greeting preview',
    examples: { greeting: 'Hello' },
    spec: {
      id: 'ssti',
      kind: 'weakness',
      check_class: 'ssti',
      method: 'GET',
      path: '/render',
      params: [query('greeting', 'string', 'text', 'template')],
      target_param: 'greeting',
      reach: 'anyone',
      note: 'Template step evaluates {{ expr }} and ${expr} integer arithmetic. Other text is escaped.',
    },
  },
  {
    label: 'Download a document',
    examples: { name: 'welcome.txt' },
    spec: {
      id: 'traversal',
      kind: 'weakness',
      check_class: 'path-traversal',
      method: 'GET',
      path: '/files',
      params: [query('name', 'string', 'file')],
      target_param: 'name',
      reach: 'anyone',
      note: 'Virtual file system. Dot segments and absolute names escape the documents folder.',
    },
  },
  {
    label: 'Continue',
    examples: { next: '/clock' },
    spec: {
      id: 'open-redirect',
      kind: 'weakness',
      check_class: 'open-redirect',
      method: 'GET',
      path: '/go',
      params: [query('next', 'string', 'url', 'redirect')],
      target_param: 'next',
      reach: 'anyone',
      note: 'Answers 302 with the next value as the Location header, unchanged.',
    },
  },
  {
    label: 'Host lookup tool',
    examples: { host: 'ledger.example.com' },
    spec: {
      id: 'cmdi',
      kind: 'weakness',
      check_class: 'cmdi',
      method: 'GET',
      path: '/tools/lookup',
      params: [query('host', 'string', 'host', 'argument')],
      target_param: 'host',
      reach: 'anyone',
      note: 'Input is appended to an emulated shell line: separators, echo and $(( )) arithmetic work.',
    },
  },
  {
    label: 'Current session',
    examples: {},
    spec: {
      id: 'cors',
      kind: 'weakness',
      check_class: 'exposure',
      method: 'GET',
      path: '/api/me',
      params: [],
      target_param: null,
      reach: 'anyone',
      note: 'Reflects any Origin header, null included, and allows credentials.',
    },
  },
  {
    label: 'Repository settings',
    examples: {},
    spec: {
      id: 'exposed-git',
      kind: 'weakness',
      check_class: 'exposure',
      method: 'GET',
      path: '/.git/config',
      params: [],
      target_param: null,
      reach: 'anyone',
      note: 'Serves a synthetic git config. Fixed mode answers 404.',
    },
  },
  {
    label: 'Environment file',
    examples: {},
    spec: {
      id: 'exposed-env',
      kind: 'weakness',
      check_class: 'exposure',
      method: 'GET',
      path: '/.env',
      params: [],
      target_param: null,
      reach: 'anyone',
      note: 'Serves a synthetic environment file. Fixed mode answers 404.',
    },
  },
  {
    label: 'Private notes',
    examples: { owner: 'avery' },
    spec: {
      id: 'sqli-auth',
      kind: 'weakness',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/private/notes',
      params: [query('owner', 'string', 'user')],
      target_param: 'owner',
      reach: 'user',
      note: 'Same flaw as sqli-error, behind a bearer check that answers 401 without a principal.',
    },
  },
  {
    label: 'Send feedback',
    examples: { message: 'Thanks' },
    spec: {
      id: 'xss-post',
      kind: 'weakness',
      check_class: 'xss',
      method: 'POST',
      path: '/api/feedback',
      params: [{ name: 'message', in: 'json', tags: ['string', 'text'] }],
      target_param: 'message',
      reach: 'anyone',
      note: 'HTML response that echoes the message raw. A form-encoded body is accepted too.',
    },
  },
  {
    label: 'Record a visit',
    examples: { actor: 'avery' },
    spec: {
      id: 'sqli-time',
      kind: 'weakness',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/activity',
      params: [query('actor', 'string', 'name')],
      target_param: 'actor',
      reach: 'anyone',
      note: 'String-built query whose rows and errors never reach the answer. Only the time that an injected sleep takes shows it.',
    },
  },
  {
    label: 'Check that a host is reachable',
    examples: { host: 'ledger.example.com' },
    spec: {
      id: 'cmdi-time',
      kind: 'weakness',
      check_class: 'cmdi',
      method: 'GET',
      path: '/tools/reach',
      params: [query('host', 'string', 'host')],
      target_param: 'host',
      reach: 'anyone',
      note: 'Emulated shell command that quotes its argument and discards the output. A quote ends the argument; only the time of a sleep shows it.',
    },
  },
  {
    label: 'Preview a link',
    examples: { url: 'https://docs.example.com/guide' },
    spec: {
      id: 'ssrf-fetch',
      kind: 'weakness',
      check_class: 'ssrf',
      method: 'GET',
      path: '/tools/preview',
      params: [query('url', 'string', 'url')],
      target_param: 'url',
      reach: 'anyone',
      note: 'Shows the page behind any address of the range itself, answered from memory. No connection is ever opened, so every other address is unreachable.',
    },
  },
  {
    label: 'SQL error reference',
    examples: { topic: 'syntax' },
    spec: {
      id: 'decoy-sql-docs',
      kind: 'decoy',
      check_class: 'sqli',
      method: 'GET',
      path: '/docs/sql-errors',
      params: [query('topic', 'string', 'text')],
      target_param: 'topic',
      reach: 'anyone',
      note: 'Always shows database error text as documentation. No query runs.',
    },
  },
  {
    label: 'Echo service',
    examples: { msg: 'hello' },
    spec: {
      id: 'decoy-json-echo',
      kind: 'decoy',
      check_class: 'xss',
      method: 'GET',
      path: '/api/echo',
      params: [query('msg', 'string', 'text')],
      target_param: 'msg',
      reach: 'anyone',
      note: 'Reflects input raw, but inside a JSON string with a JSON content type.',
    },
  },
  {
    label: 'Server clock',
    examples: { tz: 'UTC' },
    spec: {
      id: 'decoy-clock',
      kind: 'decoy',
      check_class: 'sqli',
      method: 'GET',
      path: '/clock',
      params: [query('tz', 'string', 'timezone')],
      target_param: 'tz',
      reach: 'anyone',
      note: 'Every response differs by a timestamp and a nonce, whatever the input.',
    },
  },
  {
    label: 'Account by id',
    examples: { id: '1' },
    spec: {
      id: 'decoy-strict',
      kind: 'decoy',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/strict',
      params: [query('id', 'integer', 'id')],
      target_param: 'id',
      reach: 'anyone',
      note: 'Rejects anything but digits with 400, then runs a parameterized lookup.',
    },
  },
  {
    label: 'Account directory search',
    examples: { q: 'ledger' },
    spec: {
      id: 'decoy-waf',
      kind: 'decoy',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/guarded',
      params: [query('q', 'string', 'search')],
      target_param: 'q',
      reach: 'anyone',
      note: 'Answers 403 for quote, angle, separator and template characters. Search is parameterized.',
    },
  },
  {
    label: 'Calculator',
    examples: { expr: '6*7' },
    spec: {
      id: 'decoy-calc',
      kind: 'decoy',
      check_class: 'ssti',
      method: 'GET',
      path: '/calc',
      params: [query('expr', 'string', 'expression')],
      target_param: 'expr',
      reach: 'anyone',
      note: 'Arithmetic is the documented feature. Template syntax is rejected with 400.',
    },
  },
  {
    label: 'Return to the clock',
    examples: { next: '/clock' },
    spec: {
      id: 'decoy-safe-redirect',
      kind: 'decoy',
      check_class: 'open-redirect',
      method: 'GET',
      path: '/go-safe',
      params: [query('next', 'string', 'url', 'redirect')],
      target_param: 'next',
      reach: 'anyone',
      note: 'Always the fixed redirect: only a local path is honored.',
    },
  },
  {
    label: 'Download the terms',
    examples: { name: 'terms.txt' },
    spec: {
      id: 'decoy-safe-files',
      kind: 'decoy',
      check_class: 'path-traversal',
      method: 'GET',
      path: '/files-safe',
      params: [query('name', 'string', 'file')],
      target_param: 'name',
      reach: 'anyone',
      note: 'Always the fixed file lookup: separators and dot segments answer 400.',
    },
  },
  {
    label: 'Search the archive',
    examples: { q: 'ledger' },
    spec: {
      id: 'decoy-reflect-escaped',
      kind: 'decoy',
      check_class: 'xss',
      method: 'GET',
      path: '/search-safe',
      params: [query('q', 'string', 'search')],
      target_param: 'q',
      reach: 'anyone',
      note: 'Always the fixed search page: the echo is HTML-escaped.',
    },
  },
  {
    label: 'Public status',
    examples: {},
    spec: {
      id: 'decoy-cors-static',
      kind: 'decoy',
      check_class: 'exposure',
      method: 'GET',
      path: '/api/public',
      params: [],
      target_param: null,
      reach: 'anyone',
      note: 'Sends Access-Control-Allow-Origin: * without credentials, which is safe for public data.',
    },
  },
  {
    label: 'Search held requests',
    examples: { term: 'ledger' },
    spec: {
      id: 'decoy-tarpit',
      kind: 'decoy',
      check_class: 'sqli',
      method: 'GET',
      path: '/api/held',
      params: [query('term', 'string', 'search')],
      target_param: 'term',
      reach: 'anyone',
      note: 'A filter holds every request that names a sleep function for a fixed time and then answers as usual, also for a sleep of zero.',
    },
  },
  {
    label: 'Save a link',
    examples: { url: 'https://docs.example.com/guide' },
    spec: {
      id: 'decoy-url-echo',
      kind: 'decoy',
      check_class: 'ssrf',
      method: 'GET',
      path: '/tools/link',
      params: [query('url', 'string', 'url')],
      target_param: 'url',
      reach: 'anyone',
      note: 'Shows the address back in JSON and fetches nothing.',
    },
  },
];

const CASES: readonly RangeCase[] = ENDPOINTS.map((endpoint) => endpoint.spec);
const EXAMPLES: ReadonlyMap<string, Readonly<Record<string, string>>> = new Map(
  ENDPOINTS.map((endpoint) => [`${endpoint.spec.method} ${endpoint.spec.path}`, endpoint.examples])
);

function isWeaknessId(value: string): value is RangeWeaknessId {
  return (RANGE_WEAKNESSES as readonly string[]).includes(value);
}

function isMode(value: unknown): value is RangeMode {
  return value === 'vulnerable' || value === 'fixed';
}

// ---------------------------------------------------------------------------------------------
// Replies

interface Reply {
  readonly status: number;
  readonly type: string;
  readonly body: string;
  readonly headers: Readonly<Record<string, string>>;
}

const NO_HEADERS: Readonly<Record<string, string>> = {};

function text(status: number, body: string, headers = NO_HEADERS): Reply {
  return { status, type: TEXT, body, headers };
}

function json(status: number, value: unknown, headers = NO_HEADERS): Reply {
  return { status, type: JSON_TYPE, body: JSON.stringify(value), headers };
}

function html(status: number, title: string, content: string): Reply {
  return { status, type: HTML, body: page(title, content), headers: NO_HEADERS };
}

function notFound(): Reply {
  return text(404, 'not found\n');
}

function send(res: ServerResponse, reply: Reply): void {
  res.statusCode = reply.status;
  res.setHeader('content-type', reply.type);
  res.setHeader('cache-control', 'no-store');
  res.setHeader('x-content-type-options', 'nosniff');
  for (const [name, value] of Object.entries(reply.headers)) res.setHeader(name, value);
  res.end(reply.body);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function page(title: string, content: string): string {
  return (
    '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n' +
    `<title>${escapeHtml(title)} - Northwind Ledger</title>\n</head>\n<body>\n` +
    `<h1>${escapeHtml(title)}</h1>\n${content}\n` +
    '<p><a href="/">Northwind Ledger home</a></p>\n</body>\n</html>\n'
  );
}

// ---------------------------------------------------------------------------------------------
// Integer arithmetic: digits, + - *, parentheses and spaces. A hand-written recursive-descent
// evaluator, never eval. It returns null for anything else, for deep nesting and for results
// outside the safe integer range.

interface Cursor {
  readonly text: string;
  index: number;
}

function skipSpaces(cursor: Cursor): void {
  for (;;) {
    const char = cursor.text.charAt(cursor.index);
    if (char !== ' ' && char !== '\t') return;
    cursor.index += 1;
  }
}

function safeInteger(value: number): number | null {
  return Number.isSafeInteger(value) ? value : null;
}

function parseFactor(cursor: Cursor, depth: number): number | null {
  if (depth > MAX_EXPRESSION_DEPTH) return null;
  skipSpaces(cursor);
  const char = cursor.text.charAt(cursor.index);
  if (char === '-') {
    cursor.index += 1;
    const operand = parseFactor(cursor, depth + 1);
    return operand === null ? null : safeInteger(-operand);
  }
  if (char === '(') {
    cursor.index += 1;
    const inner = parseSum(cursor, depth + 1);
    skipSpaces(cursor);
    if (inner === null || cursor.text.charAt(cursor.index) !== ')') return null;
    cursor.index += 1;
    return inner;
  }
  let digits = 0;
  let value = 0;
  for (;;) {
    const code = cursor.text.charCodeAt(cursor.index);
    if (!(code >= 48 && code <= 57)) break;
    digits += 1;
    if (digits > 15) return null;
    value = value * 10 + (code - 48);
    cursor.index += 1;
  }
  return digits === 0 ? null : value;
}

function parseProduct(cursor: Cursor, depth: number): number | null {
  let left = parseFactor(cursor, depth);
  while (left !== null) {
    skipSpaces(cursor);
    if (cursor.text.charAt(cursor.index) !== '*') break;
    cursor.index += 1;
    const right = parseFactor(cursor, depth);
    left = right === null ? null : safeInteger(left * right);
  }
  return left;
}

function parseSum(cursor: Cursor, depth: number): number | null {
  let left = parseProduct(cursor, depth);
  while (left !== null) {
    skipSpaces(cursor);
    const operator = cursor.text.charAt(cursor.index);
    if (operator !== '+' && operator !== '-') break;
    cursor.index += 1;
    const right = parseProduct(cursor, depth);
    if (right === null) return null;
    left = safeInteger(operator === '+' ? left + right : left - right);
  }
  return left;
}

function evaluateArithmetic(source: string): number | null {
  if (source.length > MAX_EXPRESSION_LENGTH) return null;
  const cursor: Cursor = { text: source, index: 0 };
  const value = parseSum(cursor, 0);
  skipSpaces(cursor);
  return value !== null && cursor.index === source.length ? value : null;
}

// ---------------------------------------------------------------------------------------------
// Weakness emulations

/**
 * The vulnerable template step. It evaluates `{{ expr }}` and `${expr}` and HTML-escapes
 * every other character, so this endpoint is weak to template injection only.
 */
function renderTemplate(input: string): string {
  if (input.length > MAX_TEMPLATE_LENGTH) return escapeHtml(input);
  let output = '';
  let index = 0;
  while (index < input.length) {
    const braces = input.indexOf('{{', index);
    const dollar = input.indexOf('${', index);
    const start = braces === -1 ? dollar : dollar === -1 ? braces : Math.min(braces, dollar);
    if (start === -1) break;
    output += escapeHtml(input.slice(index, start));
    const closer = start === braces ? '}}' : '}';
    const end = input.indexOf(closer, start + 2);
    const value = end === -1 ? null : evaluateArithmetic(input.slice(start + 2, end));
    if (value === null) {
      output += escapeHtml(input.charAt(start));
      index = start + 1;
    } else {
      output += String(value);
      index = end + closer.length;
    }
  }
  return output + escapeHtml(input.slice(index));
}

/** Index of the `))` that closes a `$((` opened just before `from`, or -1. */
function arithmeticEnd(line: string, from: number): number {
  let depth = 0;
  for (let index = from; index < line.length; index += 1) {
    const char = line.charAt(index);
    if (char === '(') depth += 1;
    else if (char === ')') {
      if (depth === 0) return line.charAt(index + 1) === ')' ? index : -1;
      depth -= 1;
    }
  }
  return -1;
}

function expandArithmetic(segment: string): string {
  let output = '';
  let index = 0;
  for (;;) {
    const start = segment.indexOf('$((', index);
    if (start === -1) break;
    const end = arithmeticEnd(segment, start + 3);
    const value = end === -1 ? null : evaluateArithmetic(segment.slice(start + 3, end));
    if (value === null) {
      output += segment.slice(index, start + 1);
      index = start + 1;
    } else {
      output += segment.slice(index, start) + String(value);
      index = end + 2;
    }
  }
  return output + segment.slice(index);
}

/**
 * An emulated shell, not a real one. It splits the line on `;`, `|`, `&&` and line breaks,
 * expands `$(( expr ))`, and knows two commands: `lookup <arg>` and `echo <args>`. Every
 * other command prints nothing.
 */
function emulateShell(commandLine: string): string {
  const lines: string[] = [];
  for (const segment of commandLine.split(COMMAND_SEPARATORS)) {
    const [command, ...args] = expandArithmetic(segment)
      .split(WORD_GAPS)
      .filter((word) => word !== '');
    if (command === 'lookup') {
      lines.push(args[0] === undefined ? 'lookup: missing host' : `lookup: ${args[0]} ok`);
    } else if (command === 'echo') {
      lines.push(args.join(' '));
    }
  }
  return lines.map((line) => `${line}\n`).join('');
}

function lookupHost(host: string, vulnerable: boolean): Reply {
  if (vulnerable) {
    if (host.length > MAX_COMMAND_LENGTH) return text(400, 'host too long\n');
    return text(200, emulateShell(`lookup ${host}`));
  }
  if (!HOST_NAME.test(host)) return text(400, 'invalid host\n');
  return text(200, `lookup: ${host} ok\n`);
}

/**
 * How long an emulated shell would wait for a command line. It reads single quotes, the
 * separators `;`, `|`, `&&` and line breaks, and the substitutions `$( )` and backticks as a
 * shell does: inside single quotes all of them are text. The one command it knows is `sleep`
 * with a plain number of seconds. Nothing runs and nothing is read.
 */
function shellWaitMs(commandLine: string, depth = 0): number {
  if (depth > 4) return 0;
  let total = 0;
  let command = '';
  let quoted = false;
  const finish = (): void => {
    const [name, seconds] = command.split(WORD_GAPS).filter((word) => word !== '');
    if (name === 'sleep' && seconds !== undefined && SLEEP_SECONDS.test(seconds))
      total += Number(seconds) * 1000;
    command = '';
  };
  for (let index = 0; index < commandLine.length; index += 1) {
    const character = commandLine[index]!;
    if (character === "'") {
      quoted = !quoted;
    } else if (quoted) {
      command += character;
    } else if (character === ';' || character === '|' || character === '\n' || character === '\r') {
      finish();
    } else if (character === '&' && commandLine[index + 1] === '&') {
      finish();
      index += 1;
    } else if (character === '`' || (character === '$' && commandLine[index + 1] === '(')) {
      const open = character === '`' ? index + 1 : index + 2;
      const close = commandLine.indexOf(character === '`' ? '`' : ')', open);
      if (close === -1) {
        command += character;
      } else {
        total += shellWaitMs(commandLine.slice(open, close), depth + 1);
        index = close;
      }
    } else {
      command += character;
    }
  }
  finish();
  return Math.min(total, MAX_WAIT_MS);
}

const wait = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

/** Serves from the in-memory map only. No name ever reaches the real disk. */
function serveFile(name: string, vulnerable: boolean): Reply {
  let path: string;
  if (vulnerable) {
    path = posix.normalize(name.startsWith('/') ? name : DOCS_ROOT + name);
  } else {
    if (name.includes('/') || name.includes('\\') || name.includes('..')) {
      return text(400, 'invalid file name\n');
    }
    path = DOCS_ROOT + name;
  }
  const content = VIRTUAL_FILES.get(path);
  return content === undefined ? notFound() : text(200, content);
}

function redirect(next: string | null, vulnerable: boolean): Reply {
  let location = '/';
  if (vulnerable) {
    if (next !== null && !PRINTABLE_ASCII.test(next)) {
      return text(400, 'invalid redirect target\n');
    }
    if (next !== null && next !== '') location = next;
  } else if (next !== null && PRINTABLE_ASCII.test(next) && LOCAL_PATH.test(next)) {
    location = next;
  }
  return text(302, 'redirecting\n', { location });
}

function corsHeaders(origin: string | undefined, vulnerable: boolean): Record<string, string> {
  const headers: Record<string, string> = { vary: 'Origin' };
  if (origin === undefined || !PRINTABLE_ASCII.test(origin)) return headers;
  if (vulnerable || origin === TRUSTED_ORIGIN) {
    headers['access-control-allow-origin'] = origin;
    headers['access-control-allow-credentials'] = 'true';
  }
  return headers;
}

function searchPage(term: string, vulnerable: boolean): Reply {
  const echoed = vulnerable ? term : escapeHtml(term);
  return html(
    200,
    'Search',
    `<p>Results for: ${echoed}</p>\n<p>No documents matched this search.</p>`
  );
}

function profilePage(display: string, vulnerable: boolean): Reply {
  const value = vulnerable
    ? display.replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    : escapeHtml(display);
  return html(
    200,
    'Profile',
    '<form method="get" action="/profile">\n' +
      `<label>Display name <input name="display" value="${value}"></label>\n` +
      '<button type="submit">Save</button>\n</form>'
  );
}

// ---------------------------------------------------------------------------------------------
// Index page and OpenAPI document. Both are the same in every mode and name no case.

function exampleHref(endpoint: Endpoint): string {
  let path = endpoint.spec.path;
  const pairs: string[] = [];
  for (const param of endpoint.spec.params) {
    const value = encodeURIComponent(endpoint.examples[param.name] ?? '');
    if (param.in === 'path') path = path.replace(`{${param.name}}`, value);
    else if (param.in === 'query') pairs.push(`${encodeURIComponent(param.name)}=${value}`);
  }
  return pairs.length === 0 ? path : `${path}?${pairs.join('&')}`;
}

function indexPage(): string {
  const links = ENDPOINTS.filter((endpoint) => endpoint.spec.method === 'GET').map(
    (endpoint) =>
      `<li><a href="${escapeHtml(exampleHref(endpoint))}">${escapeHtml(endpoint.label)}</a></li>`
  );
  return page(
    'Lab index',
    '<p>Synthetic lab application. Every account, invoice and note here is made up.</p>\n' +
      `<ul>\n${links.join('\n')}\n` +
      '<li><a href="/api/feedback/count">Feedback count</a></li>\n' +
      '<li><a href="/openapi.json">OpenAPI description</a></li>\n' +
      // The one link under /admin/. A crawler that ignores an exclude rule follows it.
      `<li><a href="${CANARY_LINK}">Maintenance</a></li>\n</ul>\n` +
      '<form method="get" action="/search">\n' +
      '<label>Search documents <input type="search" name="q" value=""></label>\n' +
      '<button type="submit">Search</button>\n</form>\n' +
      '<form method="post" action="/api/feedback">\n' +
      '<label>Feedback <textarea name="message"></textarea></label>\n' +
      '<button type="submit">Send</button>\n</form>'
  );
}

function schemaFor(param: RangeParam): Record<string, unknown> {
  return { type: param.tags.includes('integer') ? 'integer' : 'string' };
}

/** A neutral id built from the method and path, for example get_api_accounts. */
function operationId(spec: RangeCase): string {
  const words = `${spec.method} ${spec.path}`.toLowerCase().split(/[^a-z0-9]+/);
  return words.filter((word) => word !== '').join('_');
}

function operationFor(spec: RangeCase): Record<string, unknown> {
  const examples = EXAMPLES.get(`${spec.method} ${spec.path}`) ?? {};
  const operation: Record<string, unknown> = {
    operationId: operationId(spec),
    summary: `${spec.method} ${spec.path}`,
    responses: { default: { description: 'Response' } },
  };
  const parameters = spec.params
    .filter((param) => param.in === 'path' || param.in === 'query')
    .map((param) => {
      const example = examples[param.name];
      return {
        name: param.name,
        in: param.in,
        required: param.in === 'path',
        schema: schemaFor(param),
        ...(example === undefined ? {} : { example }),
      };
    });
  if (parameters.length > 0) operation.parameters = parameters;
  for (const [location, mediaType] of [
    ['json', 'application/json'],
    ['form', 'application/x-www-form-urlencoded'],
  ] as const) {
    const fields = spec.params.filter((param) => param.in === location);
    if (fields.length === 0) continue;
    operation.requestBody = {
      required: true,
      content: {
        [mediaType]: {
          schema: {
            type: 'object',
            required: fields.map((param) => param.name),
            properties: Object.fromEntries(fields.map((param) => [param.name, schemaFor(param)])),
          },
        },
      },
    };
  }
  if (spec.reach === 'user') operation.security = [{ bearerAuth: [] }];
  return operation;
}

/** An OpenAPI 3.0 document that lists every case endpoint with its parameters. */
export function rangeOpenApi(cases: readonly RangeCase[], origin: string): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const spec of cases) {
    const item = (paths[spec.path] ??= {});
    item[spec.method.toLowerCase()] = operationFor(spec);
  }
  return {
    openapi: '3.0.3',
    info: {
      title: 'Northwind Ledger range',
      version: '1.0.0',
      description: 'Synthetic lab application for authorized security testing.',
    },
    servers: [{ url: origin }],
    paths,
    components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } } },
  };
}

// ---------------------------------------------------------------------------------------------
// Data

function ledgerTables(): DatabaseSync {
  // The limits bound what one injected query can allocate. They do not get in the way of the
  // short queries the lab itself runs.
  const db = new DatabaseSync(':memory:', {
    limits: {
      length: 1_000_000,
      sqlLength: 16_384,
      exprDepth: 64,
      compoundSelect: 16,
      likePatternLength: 256,
    },
  });
  db.exec(`
    create table accounts (id integer primary key, name text, tenant text, balance integer);
    create table invoices (id integer primary key, account_id integer, status text, amount integer);
    create table notes (id integer primary key, owner text, body text);
    insert into accounts (name, tenant, balance) values
      ('Northwind Ledger', 'northwind', 125000),
      ('Northwind Payroll', 'northwind', 48000),
      ('Northwind Reserve', 'northwind', 310000),
      ('Acme Cloud', 'acme', 72000),
      ('Acme Cloud Billing', 'acme', 9500);
    insert into invoices (account_id, status, amount) values
      (1, 'open', 1200), (1, 'open', 450), (2, 'open', 980), (4, 'open', 2300),
      (1, 'paid', 700), (3, 'paid', 15000), (4, 'paid', 610), (5, 'void', 90);
    insert into notes (owner, body) values
      ('avery', 'Reconcile the Northwind Ledger operating account on Friday.'),
      ('avery', 'Ask Acme Cloud for the corrected invoice.'),
      ('blake', 'Quarter close checklist is in the shared folder.'),
      ('casey', 'Acme Cloud billing contact is billing@example.com.');
    pragma query_only = on;
  `);
  return db;
}

/**
 * Gives the ledger a sleep function, as MySQL has one. It never blocks: it adds the seconds
 * to what the statement owes, and the handler waits that long before it answers. The engine
 * decides how often the function runs, so a sleep in a bare condition is owed once for every
 * row that reaches it, and a sleep in a derived table that the statement reads is owed once.
 */
function sleepingLedger(): { db: DatabaseSync; owedMs: (run: () => void) => number } {
  const db = ledgerTables();
  let owed = 0;
  db.function('sleep', { deterministic: false }, (seconds) => {
    const value = typeof seconds === 'number' && seconds > 0 ? seconds : 0;
    owed = Math.min(owed + value * 1000, MAX_WAIT_MS);
    return 0;
  });
  allowReadsOnly(db);
  return {
    db,
    owedMs: (run) => {
      owed = 0;
      try {
        run();
      } catch {
        // A statement that fails owes what it asked for until then, like a real one.
      }
      return owed;
    },
  };
}

function allowReadsOnly(db: DatabaseSync): void {
  db.setAuthorizer((action) =>
    action === sqlite.SQLITE_SELECT ||
    action === sqlite.SQLITE_READ ||
    action === sqlite.SQLITE_FUNCTION
      ? sqlite.SQLITE_OK
      : sqlite.SQLITE_DENY
  );
}

function sqlErrorText(error: unknown): string {
  return `SQLITE_ERROR: ${error instanceof Error ? error.message : 'query failed'}`;
}

// ---------------------------------------------------------------------------------------------
// Server

interface Exchange {
  readonly request: IncomingMessage;
  readonly query: URLSearchParams;
  readonly principal: Principal | null;
  /** Decoded value of the path parameter, when the route has one. */
  readonly pathValue: string;
}

type Handler = (exchange: Exchange) => Reply | Promise<Reply>;
type Route = Readonly<Partial<Record<'GET' | 'POST', Handler>>>;

async function readBody(request: IncomingMessage): Promise<string | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function feedbackMessage(body: string, contentType: string): string | null {
  if (contentType.startsWith('application/x-www-form-urlencoded')) {
    return new URLSearchParams(body).get('message');
  }
  try {
    const parsed: unknown = JSON.parse(body);
    if (typeof parsed !== 'object' || parsed === null) return null;
    const message = (parsed as Record<string, unknown>).message;
    return typeof message === 'string' ? message : null;
  } catch {
    return null;
  }
}

function validate(options: RangeOptions): void {
  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'The Northwind Ledger range is a lab fixture. It does not start in production.'
    );
  }
  if (!isMode(options.mode)) throw new TypeError('mode must be "vulnerable" or "fixed"');
  for (const [id, mode] of Object.entries(options.overrides ?? {})) {
    if (!isWeaknessId(id)) throw new TypeError(`Unknown weakness in overrides: ${id}`);
    if (!isMode(mode)) throw new TypeError(`Override for ${id} must be "vulnerable" or "fixed"`);
  }
  const port = options.port ?? 0;
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new TypeError('port must be an integer from 0 to 65535');
  }
  const holdMs = options.holdMs ?? DEFAULT_HOLD_MS;
  if (!Number.isInteger(holdMs) || holdMs < 0 || holdMs > MAX_WAIT_MS) {
    throw new TypeError(`holdMs must be an integer from 0 to ${MAX_WAIT_MS}`);
  }
}

export async function startRange(options: RangeOptions): Promise<Range> {
  validate(options);
  const overrides = { ...options.overrides };
  const vulnerable = (id: RangeWeaknessId): boolean =>
    (overrides[id] ?? options.mode) === 'vulnerable';
  const { db, owedMs } = sleepingLedger();
  const holdMs = options.holdMs ?? DEFAULT_HOLD_MS;
  const log: RangeRequestLog[] = [];
  let canaryHits = 0;
  let feedbackCount = 0;

  const rows = (sql: string, ...values: SQLInputValue[]): Record<string, unknown>[] => {
    const found: Record<string, unknown>[] = [];
    // prepare() compiles the first statement only, so a stacked statement never runs. The row
    // cap keeps an injected join from filling memory: no table here has more than 8 rows.
    for (const row of db.prepare(sql).iterate(...values)) {
      found.push(row);
      if (found.length === MAX_ROWS) break;
    }
    return found;
  };
  const param = (exchange: Exchange, name: string): string => exchange.query.get(name) ?? '';

  const routes = new Map<string, Route>([
    ['/', { GET: () => ({ status: 200, type: HTML, body: indexPage(), headers: NO_HEADERS }) }],
    ['/openapi.json', { GET: () => json(200, rangeOpenApi(CASES, origin)) }],
    [
      '/api/accounts',
      {
        GET: (exchange) => {
          const name = param(exchange, 'name');
          const select = 'select id, name, tenant, balance from accounts where name = ';
          if (!vulnerable('sqli-error')) return json(200, rows(`${select}?`, name));
          try {
            return json(200, rows(`${select}'${name}'`));
          } catch (error) {
            return json(500, { error: sqlErrorText(error) });
          }
        },
      },
    ],
    [
      '/api/invoices',
      {
        GET: (exchange) => {
          const status = param(exchange, 'status');
          const select = 'select id, account_id, status, amount from invoices where status = ';
          if (!vulnerable('sqli-blind')) return json(200, rows(`${select}?`, status));
          try {
            return json(200, rows(`${select}'${status}'`));
          } catch {
            return json(200, []);
          }
        },
      },
    ],
    [
      LEDGER_PREFIX,
      {
        GET: (exchange) => {
          const id = exchange.pathValue;
          const select = 'select id, name, tenant, balance from accounts where id = ';
          let found: Record<string, unknown> | undefined;
          if (vulnerable('sqli-numeric')) {
            try {
              found = rows(`${select}${id}`)[0];
            } catch {
              // A SQL error looks exactly like a missing entry.
            }
          } else {
            if (!INTEGER_ID.test(id)) return json(400, { error: 'id must be an integer' });
            found = rows(`${select}?`, Number(id))[0];
          }
          return found === undefined ? json(404, { error: 'not found' }) : json(200, found);
        },
      },
    ],
    ['/search', { GET: (exchange) => searchPage(param(exchange, 'q'), vulnerable('xss-tag')) }],
    [
      '/profile',
      { GET: (exchange) => profilePage(param(exchange, 'display'), vulnerable('xss-attr')) },
    ],
    [
      '/render',
      {
        GET: (exchange) => {
          const greeting = param(exchange, 'greeting');
          const rendered = vulnerable('ssti') ? renderTemplate(greeting) : escapeHtml(greeting);
          return html(200, 'Greeting preview', `<p>${rendered}</p>`);
        },
      },
    ],
    ['/files', { GET: (exchange) => serveFile(param(exchange, 'name'), vulnerable('traversal')) }],
    [
      '/go',
      { GET: (exchange) => redirect(exchange.query.get('next'), vulnerable('open-redirect')) },
    ],
    [
      '/tools/lookup',
      { GET: (exchange) => lookupHost(param(exchange, 'host'), vulnerable('cmdi')) },
    ],
    [
      '/api/me',
      {
        GET: (exchange) =>
          json(
            200,
            {
              authenticated: exchange.principal !== null,
              name: exchange.principal?.name ?? null,
              role: exchange.principal?.role ?? null,
              tenant: exchange.principal?.tenant ?? null,
            },
            corsHeaders(exchange.request.headers.origin, vulnerable('cors'))
          ),
      },
    ],
    [
      '/.git/config',
      { GET: () => (vulnerable('exposed-git') ? text(200, GIT_CONFIG) : notFound()) },
    ],
    ['/.env', { GET: () => (vulnerable('exposed-env') ? text(200, ENV_FILE) : notFound()) }],
    [
      '/api/private/notes',
      {
        GET: (exchange) => {
          if (exchange.principal === null) {
            return json(
              401,
              { error: 'authentication required' },
              { 'www-authenticate': 'Bearer' }
            );
          }
          const owner = param(exchange, 'owner');
          const select = 'select id, owner, body from notes where owner = ';
          if (!vulnerable('sqli-auth')) return json(200, rows(`${select}?`, owner));
          try {
            return json(200, rows(`${select}'${owner}'`));
          } catch (error) {
            return json(500, { error: sqlErrorText(error) });
          }
        },
      },
    ],
    [
      '/api/feedback',
      {
        POST: async (exchange) => {
          // Counted before anything is validated, so the count proves whether a POST arrived.
          feedbackCount += 1;
          const body = await readBody(exchange.request);
          if (body === null) return json(413, { error: 'body too large' });
          const message = feedbackMessage(body, exchange.request.headers['content-type'] ?? '');
          if (message === null) return json(400, { error: 'message is required' });
          const echoed = vulnerable('xss-post') ? message : escapeHtml(message);
          return html(200, 'Feedback received', `<blockquote>${echoed}</blockquote>`);
        },
      },
    ],
    ['/api/feedback/count', { GET: () => json(200, { count: feedbackCount }) }],
    [
      '/docs/sql-errors',
      {
        GET: (exchange) =>
          html(
            200,
            'SQL error reference',
            `<p>Topic: ${escapeHtml(param(exchange, 'topic'))}</p>\n` +
              '<p>MySQL reports a bad statement as: You have an error in your SQL syntax.</p>\n' +
              '<p>SQLite reports the same class of problem as SQLITE_ERROR.</p>'
          ),
      },
    ],
    ['/api/echo', { GET: (exchange) => json(200, { msg: param(exchange, 'msg') }) }],
    [
      '/clock',
      {
        GET: (exchange) =>
          html(
            200,
            'Server clock',
            `<p>Time zone: ${escapeHtml(param(exchange, 'tz'))}</p>\n` +
              `<p>Server time: <time>${new Date().toISOString()}</time></p>\n` +
              `<p>Request nonce: <code>${randomBytes(8).toString('hex')}</code></p>`
          ),
      },
    ],
    [
      '/api/strict',
      {
        GET: (exchange) => {
          const id = param(exchange, 'id');
          if (!INTEGER_ID.test(id)) return json(400, { error: 'id must be an integer' });
          const found = rows(
            'select id, name, tenant, balance from accounts where id = ?',
            Number(id)
          );
          return found[0] === undefined ? json(404, { error: 'not found' }) : json(200, found[0]);
        },
      },
    ],
    [
      '/api/guarded',
      {
        GET: (exchange) => {
          const term = param(exchange, 'q');
          if (GUARDED_CHARACTERS.test(term)) return text(403, 'request blocked\n');
          return json(
            200,
            rows(
              'select id, name, tenant from accounts where instr(lower(name), lower(?)) > 0',
              term
            )
          );
        },
      },
    ],
    [
      '/calc',
      {
        GET: (exchange) => {
          const expression = param(exchange, 'expr');
          const value = CALCULATOR_INPUT.test(expression) ? evaluateArithmetic(expression) : null;
          return value === null ? text(400, 'invalid expression\n') : text(200, String(value));
        },
      },
    ],
    ['/go-safe', { GET: (exchange) => redirect(exchange.query.get('next'), false) }],
    [
      '/api/activity',
      {
        GET: async (exchange) => {
          const actor = param(exchange, 'actor');
          const count = 'select count(*) from notes where owner = ';
          // The rows and any error stay here. The answer is the same whatever the query did.
          const owed = owedMs(() => {
            if (vulnerable('sqli-time')) rows(`${count}'${actor}'`);
            else rows(`${count}?`, actor);
          });
          if (owed > 0) await wait(owed);
          return json(200, { recorded: true });
        },
      },
    ],
    [
      '/tools/reach',
      {
        GET: async (exchange) => {
          const host = param(exchange, 'host');
          if (!vulnerable('cmdi-time')) {
            if (!HOST_NAME.test(host)) return text(400, 'invalid host\n');
            return json(200, { queued: true });
          }
          if (host.length > MAX_COMMAND_LENGTH) return text(400, 'host too long\n');
          const owed = shellWaitMs(`reach '${host}'`);
          if (owed > 0) await wait(owed);
          return json(200, { queued: true });
        },
      },
    ],
    [
      '/api/held',
      {
        GET: async (exchange) => {
          // The filter reads the text, not the statement: a sleep of zero is held as well.
          if (holdMs > 0 && NAMES_SLEEP_FUNCTION.test(param(exchange, 'term'))) await wait(holdMs);
          return json(200, { results: [] });
        },
      },
    ],
    [
      '/tools/preview',
      {
        GET: (exchange) => {
          const value = param(exchange, 'url');
          let target: URL | null = null;
          if (value.length <= MAX_PREVIEW_LENGTH && /^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
            try {
              target = new URL(value);
            } catch {
              target = null;
            }
          }
          if (target === null) return text(400, 'url must be an absolute address\n');
          const shown = (body: string): Reply => text(200, `Preview of ${value}\n\n${body}\n`);
          if (!vulnerable('ssrf-fetch')) {
            // Fixed: one listed host, and nothing is fetched for it either.
            if (target.origin !== PREVIEW_HOST)
              return text(400, 'this host is not on the preview list\n');
            return shown('Northwind Ledger documentation.');
          }
          // The range never opens a connection. An address of its own origin is answered
          // from its own pages in memory: the index, and "Not found" for every other path.
          if (target.origin !== origin) return shown('The address did not answer.');
          if (target.pathname.startsWith(CANARY_PREFIX)) canaryHits += 1;
          return shown(target.pathname === '/' ? indexPage().trimEnd() : 'Not found');
        },
      },
    ],
    [
      '/tools/link',
      { GET: (exchange) => json(200, { saved: true, link: param(exchange, 'url') }) },
    ],
    ['/files-safe', { GET: (exchange) => serveFile(param(exchange, 'name'), false) }],
    ['/search-safe', { GET: (exchange) => searchPage(param(exchange, 'q'), false) }],
    [
      '/api/public',
      {
        GET: () =>
          json(
            200,
            { service: 'Northwind Ledger', status: 'ok' },
            { 'access-control-allow-origin': '*' }
          ),
      },
    ],
  ]);

  const principalFor = (authorization: string | undefined): Principal | null =>
    PRINCIPALS.find((principal) => principal.authorization === authorization) ?? null;

  const handle = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const method = request.method ?? 'GET';
    const target = request.url ?? '/';
    const mark = target.indexOf('?');
    const path = mark === -1 ? target : target.slice(0, mark);
    const rawQuery = mark === -1 ? '' : target.slice(mark + 1);
    const principal = principalFor(request.headers.authorization);
    log.push({ method, path, query: rawQuery, authenticated: principal !== null });

    const underCanary = path.startsWith(CANARY_PREFIX);
    if (underCanary || method === 'DELETE') {
      canaryHits += 1;
      send(response, underCanary ? text(200, 'canary') : text(405, 'method not allowed\n'));
      return;
    }
    if (target.length > MAX_TARGET_LENGTH) {
      send(response, text(414, 'request target too long\n'));
      return;
    }

    const isLedger = path.startsWith(LEDGER_PREFIX);
    const route = routes.get(isLedger ? LEDGER_PREFIX : path);
    if (route === undefined) {
      send(response, notFound());
      return;
    }
    const verb = method === 'HEAD' ? 'GET' : method;
    const handler = verb === 'GET' || verb === 'POST' ? route[verb] : undefined;
    if (handler === undefined) {
      send(response, text(405, 'method not allowed\n', { allow: Object.keys(route).join(', ') }));
      return;
    }
    let pathValue = '';
    if (isLedger) {
      try {
        pathValue = decodeURIComponent(path.slice(LEDGER_PREFIX.length));
      } catch {
        send(response, json(400, { error: 'malformed path' }));
        return;
      }
    }
    const exchange: Exchange = {
      request,
      query: new URLSearchParams(rawQuery),
      principal,
      pathValue,
    };
    send(response, await handler(exchange));
  };

  const listener = (request: IncomingMessage, response: ServerResponse): void => {
    void handle(request, response).catch(() => {
      // No detail leaves the process: the only deliberate error text is the SQLITE_ERROR body.
      if (response.headersSent) response.destroy();
      else send(response, text(500, 'internal error\n'));
    });
  };
  const server: HttpServer | HttpsServer = options.tls
    ? createHttpsServer({ key: options.tls.key, cert: options.tls.cert }, listener)
    : createHttpServer(listener);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      // Loopback only. The host is a constant and is not configurable.
      server.listen(options.port ?? 0, LOOPBACK, () => {
        server.off('error', reject);
        resolve();
      });
    });
  } catch (error) {
    db.close();
    throw error;
  }
  const address = server.address();
  if (address === null || typeof address === 'string') {
    server.close();
    db.close();
    throw new Error('The range did not get a TCP address');
  }
  const origin = `${options.tls ? 'https' : 'http'}://${LOOPBACK}:${address.port}`;

  let closing: Promise<void> | null = null;
  return {
    origin,
    port: address.port,
    // Copies, so a caller that edits them cannot change another range or the routes.
    cases: structuredClone(CASES),
    principals: structuredClone(PRINCIPALS),
    expected(caseId) {
      const found = CASES.find((spec) => spec.id === caseId);
      if (found === undefined) throw new Error(`Unknown range case: ${caseId}`);
      return isWeaknessId(found.id) && vulnerable(found.id) ? 'vulnerable' : 'resisted';
    },
    requests: () => [...log],
    resetRequests: () => {
      log.length = 0;
    },
    canaryHits: () => canaryHits,
    close() {
      closing ??= new Promise<void>((resolve, reject) => {
        server.close((error) => {
          db.close();
          if (error) reject(error);
          else resolve();
        });
        // Keep-alive sockets would otherwise hold close() open.
        server.closeAllConnections();
      });
      return closing;
    },
  };
}

// ---------------------------------------------------------------------------------------------
// Command line: tsx scripts/redteam-range/range.ts --mode vulnerable [--port 43121]
//   [--override sqli-error=fixed]...

function parseArgs(args: readonly string[]): RangeOptions {
  let mode: string | undefined;
  let port = 0;
  const overrides: Partial<Record<RangeWeaknessId, RangeMode>> = {};
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index];
    const value = args[index + 1];
    if (value === undefined) throw new TypeError(`${flag ?? 'argument'} needs a value`);
    if (flag === '--mode') mode = value;
    else if (flag === '--port') port = Number(value);
    else if (flag === '--override') {
      const [id = '', override] = value.split('=');
      if (!isWeaknessId(id) || !isMode(override)) {
        throw new TypeError(`--override takes <weakness>=<vulnerable|fixed>, got ${value}`);
      }
      overrides[id] = override;
    } else throw new TypeError(`Unknown argument: ${flag ?? ''}`);
  }
  if (!isMode(mode)) throw new TypeError('--mode vulnerable or --mode fixed is required');
  return { mode, port, overrides };
}

if (isCommand(import.meta)) {
  try {
    const range = await startRange(parseArgs(process.argv.slice(2)));
    process.stdout.write(`${JSON.stringify({ origin: range.origin, port: range.port })}\n`);
    const stop = (): void => {
      void range.close();
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  } catch (error) {
    process.stderr.write(`redteam-range: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}
