// High-Volume Multi-Format SIEM parser (zero-ReDoS linear-time), declarative Sigma-style
// streaming correlation engine, O(1)/CIDR IOC matcher, WAF mitigation live-effectiveness
// analyzer, cross-layer attack-story correlator, behavioral ML window adapter, and DB records.
// Zero database, filesystem, or network side effects. Pure ASCII. Zero ReDoS.

import { z } from 'zod';
import {
  EDR_WAF_DISCLAIMER,
  ipMatchesCidr,
  normalizeIpAddress,
  parseCidr,
  parseIpv4ToUint32,
  parseIpv6ToBigInt,
  parseTimestampIso,
  scrubTelemetrySecrets,
  sha256LengthPrefixed,
  stripControlChars,
  type EdrDetection,
  type EdrEventInput,
  type ParsedCidr,
  type RuntimeCorrelatableFinding,
} from './edr.js';
import { ACTOR_KINDS, SEVERITIES, type Severity } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const SIEM_SOURCE_TYPES = [
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
  'ebpf_edr',
  'app_activity',
  'custom',
] as const;
export type SiemSourceType = (typeof SIEM_SOURCE_TYPES)[number];

export const SIEM_PARSER_FORMATS = [
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
] as const;
export type SiemParserFormat = (typeof SIEM_PARSER_FORMATS)[number];

export const SIEM_OUTCOMES = [
  'success',
  'failure',
  'denied',
  'blocked',
  'logged',
  'unknown',
] as const;
export type SiemOutcome = (typeof SIEM_OUTCOMES)[number];

export const SIEM_WAF_ACTIONS = [
  'log',
  'count',
  'challenge',
  'block',
  'allow',
  'rate_limit',
] as const;
export type SiemWafAction = (typeof SIEM_WAF_ACTIONS)[number];

export const SIEM_IOC_TYPES = ['ip', 'cidr', 'domain', 'sha256', 'user_agent', 'ja3'] as const;
export type SiemIocType = (typeof SIEM_IOC_TYPES)[number];

export const SIEM_MAX_LINE_BYTES = 65_536;
export const SIEM_MAX_BATCH_LINES = 10_000;
export const SIEM_MAX_BATCH_BYTES = 10 * 1024 * 1024;
export const SIEM_MAX_TAGS = 32;
export const SIEM_MAX_INDICATORS = 32;

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const JA3_HEX_PATTERN = /^[0-9a-f]{32}$/;
const SEQUENCE_PATTERN = /^[0-9]+$/;
const COUNTRY_PATTERN = /^[A-Z]{2}$/;
const RULE_KEY_PATTERN = /^[a-z][a-z0-9_:-]{1,99}$/;
const ATTR_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

// ---------------------------------------------------------------------------
// 1. Canonical Normalized SIEM Event Schema
// ---------------------------------------------------------------------------

export const siemEventInputSchema = z.object({
  observed_at: z.string().refine((v) => !Number.isNaN(Date.parse(v)), 'Invalid ISO timestamp.'),
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: z.string().min(1).max(120),
  category: z.string().min(1).max(80),
  action: z.string().min(1).max(120),
  outcome: z.enum(SIEM_OUTCOMES).default('unknown'),
  severity: z.enum(SEVERITIES).default('info'),
  host: z.string().max(255).optional(),
  actor: z.string().max(300).optional(),
  target: z.string().max(500).optional(),
  src_ip: z
    .string()
    .max(64)
    .refine((v) => normalizeIpAddress(v) !== null, 'Invalid src_ip.')
    .optional(),
  dest_ip: z
    .string()
    .max(64)
    .refine((v) => normalizeIpAddress(v) !== null, 'Invalid dest_ip.')
    .optional(),
  src_country: z.string().regex(COUNTRY_PATTERN).optional(),
  http_method: z.string().max(16).optional(),
  http_path: z.string().max(1024).optional(),
  http_status: z.int().min(100).max(599).optional(),
  waf_action: z.enum(SIEM_WAF_ACTIONS).optional(),
  waf_rule_id: z.string().max(200).optional(),
  user_agent: z.string().max(512).optional(),
  message: z.string().max(2000).optional(),
  tags: z.array(z.string().min(1).max(64)).max(SIEM_MAX_TAGS).default([]),
  indicators: z.array(z.string().min(1).max(256)).max(SIEM_MAX_INDICATORS).default([]),
  mitre_techniques: z.array(z.string().min(1).max(32)).max(24).default([]),
  attrs: z.record(z.string().max(64), z.unknown()).default({}),
  raw_digest: z.string().regex(SHA256_HEX_PATTERN),
});

export type NormalizedSiemEvent = z.output<typeof siemEventInputSchema>;

// ---------------------------------------------------------------------------
// 2. Shared Linear-Time Parser Helpers (Zero ReDoS)
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function cleanText(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = stripControlChars(value, maxLen);
  return cleaned.length > 0 ? cleaned : undefined;
}

function cleanSecretScrubbed(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const scrubbed = scrubTelemetrySecrets(stripControlChars(value, maxLen * 2))
    .slice(0, maxLen)
    .trim();
  return scrubbed.length > 0 ? scrubbed : undefined;
}

function cleanCountry(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const upper = value.trim().toUpperCase();
  return COUNTRY_PATTERN.test(upper) ? upper : undefined;
}

function cleanHttpStatus(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599) {
    return value;
  }
  if (typeof value === 'string' && /^[1-5][0-9]{2}$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return undefined;
}

function cleanHttpMethod(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const upper = stripControlChars(value, 16).toUpperCase();
  return /^[A-Z]{2,16}$/.test(upper) ? upper : undefined;
}

function normalizeWafAction(raw: unknown): SiemWafAction | undefined {
  const s = cleanText(raw, 40)?.toLowerCase();
  if (!s) return undefined;
  if (s === 'block' || s === 'deny' || s === 'drop' || s === 'blocked' || s === 'reject')
    return 'block';
  if (
    s === 'challenge' ||
    s === 'managed_challenge' ||
    s === 'jschallenge' ||
    s === 'captcha' ||
    s === 'interactive_challenge'
  ) {
    return 'challenge';
  }
  if (s === 'rate_limit' || s === 'ratelimit' || s === 'throttle' || s === 'limit_req') {
    return 'rate_limit';
  }
  if (s === 'count' || s === 'simulate') return 'count';
  if (s === 'log' || s === 'audit' || s === 'preview' || s === 'detect') return 'log';
  if (s === 'allow' || s === 'pass' || s === 'skip' || s === 'bypass') return 'allow';
  return undefined;
}

function mapSeverityString(raw: unknown, fallback: Severity = 'info'): Severity {
  const s = cleanText(raw, 32)?.toLowerCase();
  if (!s) return fallback;
  if (
    s === 'critical' ||
    s === 'crit' ||
    s === 'emergency' ||
    s === 'alert' ||
    s === 'fatal' ||
    s === 'very-high'
  ) {
    return 'critical';
  }
  if (s === 'high' || s === 'error' || s === 'err') return 'high';
  if (s === 'medium' || s === 'med' || s === 'warn' || s === 'warning') return 'medium';
  if (s === 'low' || s === 'notice') return 'low';
  if (s === 'info' || s === 'informational' || s === 'debug') return 'info';
  if (/^[0-9]{1,2}$/.test(s)) {
    const n = Number.parseInt(s, 10);
    if (n >= 9) return 'critical';
    if (n >= 7) return 'high';
    if (n >= 4) return 'medium';
    if (n >= 2) return 'low';
    return 'info';
  }
  return fallback;
}

function uniqueBounded(
  items: readonly (string | undefined)[],
  maxItems: number,
  maxLen: number
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (!item) continue;
    const clean = stripControlChars(item, maxLen);
    if (clean.length === 0 || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= maxItems) break;
  }
  return out;
}

const WAF_SENSITIVE_PROBE_SEGMENTS: readonly string[] = [
  '/.env',
  '/.git',
  '/actuator',
  '/wp-login',
  '/wp-admin',
  '/phpmyadmin',
  '/etc/passwd',
  '/.aws/',
  '/swagger',
  '/debug/pprof',
  '/server-status',
];

/** Linear-time HTTP attack-signal classifier for WAF telemetry tagging (zero backtracking regexes). */
function classifyHttpAttackTags(path: string | undefined, userAgent: string | undefined): string[] {
  const tags: string[] = [];
  const pLower = (path ?? '').toLowerCase();
  const uaLower = (userAgent ?? '').toLowerCase();

  if (
    pLower.includes('union select') ||
    pLower.includes('union%20select') ||
    pLower.includes('union+select') ||
    pLower.includes("' or 1=1") ||
    pLower.includes('%27%20or%201%3d1') ||
    pLower.includes('or%201=1') ||
    pLower.includes('sleep(') ||
    pLower.includes('benchmark(') ||
    pLower.includes('information_schema')
  ) {
    tags.push('sqli', 'attack');
  }
  if (
    pLower.includes('<script') ||
    pLower.includes('%3cscript') ||
    pLower.includes('onerror=') ||
    pLower.includes('onload=') ||
    pLower.includes('javascript:')
  ) {
    tags.push('xss', 'attack');
  }
  if (
    pLower.includes('../') ||
    pLower.includes('..%2f') ||
    pLower.includes('%2e%2e/') ||
    pLower.includes('..%5c') ||
    pLower.includes('/etc/passwd')
  ) {
    tags.push('path_traversal', 'attack');
  }
  if (
    pLower.includes('169.254.169.254') ||
    pLower.includes('fd00:ec2::254') ||
    pLower.includes('metadata.google.internal')
  ) {
    tags.push('ssrf', 'attack');
  }
  if (
    pLower.includes('${jndi:') ||
    pLower.includes('%24%7bjndi') ||
    pLower.includes(';cat ') ||
    pLower.includes('|sh') ||
    pLower.includes('cmd=') ||
    pLower.includes('/bin/sh')
  ) {
    tags.push('rce', 'attack');
  }
  if (WAF_SENSITIVE_PROBE_SEGMENTS.some((seg) => pLower.includes(seg))) {
    tags.push('sensitive_probe', 'probe');
  }
  if (
    uaLower.includes('sqlmap') ||
    uaLower.includes('nikto') ||
    uaLower.includes('nuclei') ||
    uaLower.includes('masscan') ||
    uaLower.includes('gobuster') ||
    uaLower.includes('ffuf') ||
    uaLower.includes('wpscan')
  ) {
    tags.push('scanner', 'attack');
  }
  if (
    pLower.includes('/login') ||
    pLower.includes('/signin') ||
    pLower.includes('/auth/') ||
    pLower.includes('/oauth/token') ||
    pLower.includes('/api/v1/auth')
  ) {
    tags.push('auth_endpoint');
  }

  return uniqueBounded(tags, 16, 64);
}

const MONTH_INDEX: Record<string, number> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

/** Parses NGINX/Apache CLF timestamp `28/Dec/2026:12:34:56 +0000` in O(1) without backtracking regexes. */
function parseClfTimestamp(raw: string): string | null {
  if (raw.length < 20 || raw.length > 32) return null;
  const slash1 = raw.indexOf('/');
  const slash2 = raw.indexOf('/', slash1 + 1);
  const colon1 = raw.indexOf(':', slash2 + 1);
  if (slash1 !== 2 || slash2 !== 6 || colon1 !== 11) return null;
  const day = Number.parseInt(raw.slice(0, 2), 10);
  const mon = MONTH_INDEX[raw.slice(3, 6).toLowerCase()];
  const year = Number.parseInt(raw.slice(7, 11), 10);
  const timeAndZone = raw.slice(12).trim();
  const spaceIdx = timeAndZone.indexOf(' ');
  const timePart = spaceIdx >= 0 ? timeAndZone.slice(0, spaceIdx) : timeAndZone;
  const tzPart = spaceIdx >= 0 ? timeAndZone.slice(spaceIdx + 1).trim() : '+0000';
  const timePieces = timePart.split(':');
  if (
    mon === undefined ||
    timePieces.length !== 3 ||
    !Number.isInteger(day) ||
    !Number.isInteger(year)
  ) {
    return null;
  }
  const hour = Number.parseInt(timePieces[0] ?? '', 10);
  const min = Number.parseInt(timePieces[1] ?? '', 10);
  const sec = Number.parseInt(timePieces[2] ?? '', 10);
  if (
    day < 1 ||
    day > 31 ||
    year < 1970 ||
    year > 2100 ||
    hour < 0 ||
    hour > 23 ||
    min < 0 ||
    min > 59 ||
    sec < 0 ||
    sec > 60
  ) {
    return null;
  }
  let offsetMinutes = 0;
  if (/^[+-][0-9]{4}$/.test(tzPart)) {
    const sign = tzPart[0] === '-' ? -1 : 1;
    const tzH = Number.parseInt(tzPart.slice(1, 3), 10);
    const tzM = Number.parseInt(tzPart.slice(3, 5), 10);
    offsetMinutes = sign * (tzH * 60 + tzM);
  }
  const utcMs = Date.UTC(year, mon, day, hour, min, sec) - offsetMinutes * 60_000;
  const d = new Date(utcMs);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function parseRfc3164Timestamp(
  monStr: string,
  dayStr: string,
  timeStr: string,
  defaultYear: number
): string | null {
  const mon = MONTH_INDEX[monStr.toLowerCase()];
  if (mon === undefined) return null;
  if (!/^[0-9]{1,2}$/.test(dayStr)) return null;
  const day = Number.parseInt(dayStr, 10);
  const parts = timeStr.split(':');
  if (parts.length !== 3) return null;
  const h = Number.parseInt(parts[0] ?? '', 10);
  const m = Number.parseInt(parts[1] ?? '', 10);
  const s = Number.parseInt(parts[2] ?? '', 10);
  if (day < 1 || day > 31 || h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 60) return null;
  const d = new Date(Date.UTC(defaultYear, mon, day, h, m, s));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function buildDigest(sourceType: SiemSourceType, sourceName: string, rawLine: string): string {
  return sha256LengthPrefixed(['siem_v1', sourceType, sourceName.toLowerCase(), rawLine.trim()]);
}

function looksLikeClfLine(line: string): boolean {
  const firstSpace = line.indexOf(' ');
  if (firstSpace < 2 || firstSpace > 46) return false;
  const candidateIp = line.slice(0, firstSpace);
  if (normalizeIpAddress(candidateIp) === null) return false;
  const bracketOpen = line.indexOf('[', firstSpace);
  const bracketClose = bracketOpen > 0 ? line.indexOf(']', bracketOpen) : -1;
  const quoteOpen = bracketClose > 0 ? line.indexOf('"', bracketClose) : -1;
  return bracketOpen > 0 && bracketClose > bracketOpen && quoteOpen > bracketClose;
}

function looksLikeRfc3164(line: string): boolean {
  if (line.length < 16) return false;
  const mon = line.slice(0, 3).toLowerCase();
  if (MONTH_INDEX[mon] === undefined) return false;
  return line[3] === ' ';
}

// ---------------------------------------------------------------------------
// 3. Auto-Format Detector & 6 Linear-Time SIEM Parsers
// ---------------------------------------------------------------------------

/** Detects SIEM wire format in O(n) linear time without backtracking regexes. */
export function detectSiemFormat(rawLine: string): SiemParserFormat | null {
  if (typeof rawLine !== 'string') return null;
  const trimmed = rawLine.trim();
  if (trimmed.length === 0 || Buffer.byteLength(trimmed, 'utf8') > SIEM_MAX_LINE_BYTES) {
    return null;
  }

  // CEF can appear standalone or wrapped in a syslog prefix
  const cefIndex = trimmed.indexOf('CEF:0|');
  if (cefIndex === 0 || (cefIndex > 0 && cefIndex < 160 && !trimmed.startsWith('{'))) {
    return 'cef';
  }

  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return null;
    }
    if (!isRecord(parsed)) return null;

    if (
      (typeof parsed.apiVersion === 'string' && parsed.apiVersion.startsWith('audit.k8s.io/')) ||
      (parsed.kind === 'Event' &&
        typeof parsed.auditID === 'string' &&
        typeof parsed.verb === 'string')
    ) {
      return 'k8s_audit';
    }
    if (
      typeof parsed.class_uid === 'number' &&
      (typeof parsed.category_uid === 'number' ||
        typeof parsed.activity_id === 'number' ||
        isRecord(parsed.metadata))
    ) {
      return 'ocsf';
    }
    if (
      (typeof parsed.eventSource === 'string' && typeof parsed.eventName === 'string') ||
      (isRecord(parsed.protoPayload) &&
        (typeof parsed.logName === 'string' ||
          typeof parsed.protoPayload.methodName === 'string')) ||
      (parsed.operationName !== undefined &&
        (typeof parsed.resourceId === 'string' || typeof parsed.caller === 'string'))
    ) {
      return 'cloud_audit';
    }
    if (
      typeof parsed.RayID === 'string' ||
      typeof parsed.webaclId === 'string' ||
      (isRecord(parsed.httpRequest) && typeof parsed.action === 'string') ||
      (typeof parsed.ClientIP === 'string' &&
        (parsed.ClientRequestURI !== undefined || parsed.EdgeResponseStatus !== undefined)) ||
      ((parsed.request_uri !== undefined || parsed.uri !== undefined) &&
        (parsed.remote_addr !== undefined || parsed.status !== undefined))
    ) {
      return 'waf_http';
    }
    return null;
  }

  if (trimmed.startsWith('<')) {
    const close = trimmed.indexOf('>');
    if (close >= 2 && close <= 4 && /^[0-9]{1,3}$/.test(trimmed.slice(1, close))) {
      return 'syslog';
    }
  }

  if (looksLikeClfLine(trimmed)) return 'waf_http';
  if (looksLikeRfc3164(trimmed)) return 'syslog';

  return null;
}

export interface SiemParseOptions {
  readonly formatHint?: SiemParserFormat;
  readonly defaultSourceName?: string;
  readonly defaultTimestamp?: string;
  readonly defaultYear?: number;
}

export type SiemParseLineResult =
  | { readonly ok: true; readonly event: NormalizedSiemEvent }
  | { readonly ok: false; readonly reason: string };

function parseOcsfObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  const observedAt =
    parseTimestampIso(obj.time) ?? parseTimestampIso(obj.start_time) ?? options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'OCSF event missing valid timestamp.' };

  const meta = isRecord(obj.metadata) ? obj.metadata : undefined;
  const product = meta && isRecord(meta.product) ? meta.product : undefined;
  const sourceName =
    cleanText(product?.name, 120) ??
    cleanText(meta?.log_provider, 120) ??
    options.defaultSourceName ??
    'ocsf';
  const category =
    cleanText(obj.category_name, 80) ??
    (typeof obj.category_uid === 'number' ? `ocsf_cat_${obj.category_uid}` : 'ocsf');
  const action =
    cleanText(obj.activity_name, 120) ??
    cleanText(obj.class_name, 120) ??
    (typeof obj.class_uid === 'number' ? `ocsf_class_${obj.class_uid}` : 'event');

  const sevId = typeof obj.severity_id === 'number' ? obj.severity_id : undefined;
  let severity: Severity = mapSeverityString(obj.severity, 'info');
  if (sevId !== undefined) {
    if (sevId >= 5) severity = 'critical';
    else if (sevId === 4) severity = 'high';
    else if (sevId === 3) severity = 'medium';
    else if (sevId === 2) severity = 'low';
    else severity = 'info';
  }

  const statusId = typeof obj.status_id === 'number' ? obj.status_id : undefined;
  const statusStr = cleanText(obj.status, 32)?.toLowerCase();
  let outcome: SiemOutcome = 'unknown';
  if (statusStr === 'blocked' || statusStr === 'dropped') outcome = 'blocked';
  else if (statusStr === 'denied') outcome = 'denied';
  else if (statusId === 1 || statusStr === 'success') outcome = 'success';
  else if (statusId === 2 || statusStr === 'failure') outcome = 'failure';

  const actorObj = isRecord(obj.actor) ? obj.actor : undefined;
  const actorUser = actorObj && isRecord(actorObj.user) ? actorObj.user : undefined;
  const device = isRecord(obj.device) ? obj.device : undefined;
  const srcEnd = isRecord(obj.src_endpoint) ? obj.src_endpoint : undefined;
  const dstEnd = isRecord(obj.dst_endpoint) ? obj.dst_endpoint : undefined;
  const httpReq = isRecord(obj.http_request) ? obj.http_request : undefined;
  const httpUrl = httpReq && isRecord(httpReq.url) ? httpReq.url : undefined;
  const httpRes = isRecord(obj.http_response) ? obj.http_response : undefined;

  const srcIp = normalizeIpAddress(cleanText(srcEnd?.ip, 64) ?? '') ?? undefined;
  const destIp = normalizeIpAddress(cleanText(dstEnd?.ip, 64) ?? '') ?? undefined;
  const host =
    cleanText(device?.hostname, 255) ??
    cleanText(dstEnd?.hostname, 255) ??
    cleanText(srcEnd?.hostname, 255);
  const actor =
    cleanText(actorUser?.email_addr, 300) ??
    cleanText(actorUser?.name, 300) ??
    cleanText(actorUser?.uid, 300);
  const target = cleanText(httpUrl?.path, 500) ?? cleanText(dstEnd?.hostname, 500);
  const httpPath = cleanSecretScrubbed(httpUrl?.path, 1024);
  const userAgent = cleanText(httpReq?.user_agent, 512);

  const mitre: string[] = [];
  if (Array.isArray(obj.attacks)) {
    for (const atk of obj.attacks) {
      if (isRecord(atk) && isRecord(atk.technique)) {
        const uid = cleanText(atk.technique.uid, 32);
        if (uid) mitre.push(uid);
      }
    }
  }

  const indicators: (string | undefined)[] = [srcIp, destIp];
  if (Array.isArray(obj.observables)) {
    for (const obs of obj.observables) {
      if (isRecord(obs)) indicators.push(cleanText(obs.value, 256));
    }
  }

  const attrs: Record<string, unknown> = {};
  if (typeof obj.class_uid === 'number') attrs.class_uid = obj.class_uid;
  if (typeof obj.category_uid === 'number') attrs.category_uid = obj.category_uid;
  if (typeof obj.activity_id === 'number') attrs.activity_id = obj.activity_id;
  if (cleanText(meta?.version, 32)) attrs.ocsf_version = cleanText(meta?.version, 32);

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'ocsf',
      source_name: sourceName,
      category,
      action,
      outcome,
      severity,
      host,
      actor,
      target,
      src_ip: srcIp,
      dest_ip: destIp,
      http_method: cleanHttpMethod(httpReq?.http_method),
      http_path: httpPath,
      http_status: cleanHttpStatus(httpRes?.code),
      user_agent: userAgent,
      message: cleanSecretScrubbed(obj.message, 2000),
      tags: uniqueBounded(
        ['ocsf', ...classifyHttpAttackTags(httpPath, userAgent)],
        SIEM_MAX_TAGS,
        64
      ),
      indicators: uniqueBounded(indicators, SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('ocsf', sourceName, rawLine),
    }),
  };
}

function unescapeCefValue(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n' || next === 'r') out += ' ';
      else if (next === '\\' || next === '=' || next === '|') out += next;
      else out += next ?? '';
      i += 1;
    } else {
      out += ch ?? '';
    }
  }
  return stripControlChars(out);
}

/** Linear character-by-character CEF extension `key=value` parser (zero ReDoS). */
function parseCefExtensions(ext: string): Record<string, string> {
  const result = Object.create(null) as Record<string, string>;
  const matches: { key: string; keyStart: number; valStart: number }[] = [];
  const n = ext.length;

  let i = 0;
  while (i < n) {
    // Skip spaces
    while (i < n && ext.charCodeAt(i) === 0x20) i += 1;
    const tokenStart = i;
    // Scan until space or unescaped '='
    let eqPos = -1;
    while (i < n) {
      const c = ext.charCodeAt(i);
      if (c === 0x5c && i + 1 < n) {
        i += 2;
        continue;
      }
      if (c === 0x20) break;
      if (c === 0x3d && eqPos === -1) {
        eqPos = i;
        break;
      }
      i += 1;
    }
    if (eqPos > tokenStart) {
      const candidateKey = ext.slice(tokenStart, eqPos);
      if (/^[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(candidateKey)) {
        matches.push({ key: candidateKey, keyStart: tokenStart, valStart: eqPos + 1 });
        i = eqPos + 1;
        continue;
      }
    }
    // Advance to next space
    while (i < n && ext.charCodeAt(i) !== 0x20) {
      if (ext.charCodeAt(i) === 0x5c && i + 1 < n) i += 2;
      else i += 1;
    }
  }

  for (let m = 0; m < matches.length; m += 1) {
    const cur = matches[m];
    if (!cur || FORBIDDEN_PROTO_KEYS.has(cur.key)) continue;
    const next = matches[m + 1];
    const valEnd = next ? next.keyStart : n;
    const rawVal = ext.slice(cur.valStart, valEnd).trim();
    result[cur.key] = unescapeCefValue(rawVal);
  }
  return result;
}

function parseCefLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const trimmed = rawLine.trim();
  const cefStart = trimmed.indexOf('CEF:0|');
  if (cefStart < 0) return { ok: false, reason: 'Missing CEF:0| header.' };

  const prefix = cefStart > 0 ? trimmed.slice(0, cefStart).trim() : '';
  const body = trimmed.slice(cefStart + 'CEF:0|'.length);

  // Split exactly 6 header pipes (DeviceVendor|DeviceProduct|DeviceVersion|SignatureID|Name|Severity|Extension)
  const fields: string[] = [];
  let current = '';
  let idx = 0;
  while (idx < body.length && fields.length < 6) {
    const ch = body[idx];
    if (ch === '\\' && idx + 1 < body.length) {
      current += body[idx + 1] ?? '';
      idx += 2;
      continue;
    }
    if (ch === '|') {
      fields.push(stripControlChars(current, 256));
      current = '';
      idx += 1;
      continue;
    }
    current += ch ?? '';
    idx += 1;
  }
  if (fields.length < 6) {
    return { ok: false, reason: 'CEF header must contain 7 pipe-delimited fields.' };
  }
  const extensionStr = body.slice(idx);
  const ext = parseCefExtensions(extensionStr);

  const vendor = fields[0] || 'unknown';
  const product = fields[1] || 'cef';
  const sigId = fields[3] || 'event';
  const name = fields[4] || sigId;
  const sevRaw = fields[5] || 'info';
  const sourceName = cleanText(`${vendor}:${product}`, 120) ?? options.defaultSourceName ?? 'cef';

  const observedAt =
    parseTimestampIso(ext.rt) ??
    parseTimestampIso(ext.end) ??
    parseTimestampIso(ext.start) ??
    parseTimestampIso(ext.deviceReceiptTime) ??
    options.defaultTimestamp ??
    new Date().toISOString();

  const srcIp = normalizeIpAddress(ext.src ?? ext.c6a2 ?? '') ?? undefined;
  const destIp = normalizeIpAddress(ext.dst ?? ext.c6a3 ?? '') ?? undefined;
  const wafAction = normalizeWafAction(ext.act);
  const actLower = (ext.act ?? '').toLowerCase();
  let outcome: SiemOutcome = 'unknown';
  if (wafAction === 'block' || actLower.includes('block') || actLower.includes('drop'))
    outcome = 'blocked';
  else if (actLower.includes('deny') || actLower.includes('denied')) outcome = 'denied';
  else if (actLower.includes('fail')) outcome = 'failure';
  else if (wafAction === 'log' || wafAction === 'count' || actLower.includes('alert'))
    outcome = 'logged';
  else if (wafAction === 'allow' || actLower.includes('allow') || actLower.includes('accept')) {
    outcome = 'success';
  }

  let prefixHost: string | undefined;
  if (prefix.length > 0) {
    const tokens = prefix.split(/\s+/);
    prefixHost = cleanText(tokens[tokens.length - 1], 255);
  }
  const host = cleanText(ext.dhost ?? ext.dvchost ?? ext.shost ?? prefixHost, 255);
  const actor = cleanText(ext.suser ?? ext.duser ?? ext.suid, 300);
  const httpPath = cleanSecretScrubbed(ext.request, 1024);
  const userAgent = cleanText(ext.requestClientApplication, 512);
  const message = cleanSecretScrubbed(ext.msg ?? name, 2000);

  const indicators = uniqueBounded(
    [srcIp, destIp, cleanText(ext.fileHash, 128), cleanText(ext.dhost, 255)],
    SIEM_MAX_INDICATORS,
    256
  );

  const attrs: Record<string, unknown> = {
    cef_vendor: vendor,
    cef_product: product,
    cef_version: fields[2] || '0',
    cef_signature_id: sigId,
  };
  if (ext.cs1) attrs.cs1 = scrubTelemetrySecrets(ext.cs1).slice(0, 256);
  if (ext.cs2) attrs.cs2 = scrubTelemetrySecrets(ext.cs2).slice(0, 256);

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'cef',
      source_name: sourceName,
      category: cleanText(ext.cat, 80) ?? 'cef_alert',
      action: cleanText(ext.act ?? sigId, 120) ?? 'cef_event',
      outcome,
      severity: mapSeverityString(sevRaw, 'info'),
      host,
      actor,
      target: cleanText(ext.fname ?? ext.request ?? ext.dhost, 500),
      src_ip: srcIp,
      dest_ip: destIp,
      http_method: cleanHttpMethod(ext.requestMethod),
      http_path: httpPath,
      waf_action: wafAction,
      waf_rule_id: cleanText(ext.cs1Label === 'RuleID' ? ext.cs1 : sigId, 200),
      user_agent: userAgent,
      message,
      tags: uniqueBounded(
        ['cef', ...classifyHttpAttackTags(httpPath, userAgent)],
        SIEM_MAX_TAGS,
        64
      ),
      indicators,
      mitre_techniques: [],
      attrs,
      raw_digest: buildDigest('cef', sourceName, rawLine),
    }),
  };
}

function mapSyslogSeverity(code: number): Severity {
  if (code <= 2) return 'critical';
  if (code === 3) return 'high';
  if (code === 4) return 'medium';
  if (code === 5) return 'low';
  return 'info';
}

function extractSyslogAuthSignals(msg: string): {
  actor?: string | undefined;
  src_ip?: string | undefined;
  action?: string | undefined;
  outcome?: SiemOutcome | undefined;
  tags: string[];
} {
  const lower = msg.toLowerCase();
  const tags: string[] = [];
  let action: string | undefined;
  let outcome: SiemOutcome | undefined;

  if (
    lower.includes('failed password') ||
    lower.includes('authentication failure') ||
    lower.includes('invalid user')
  ) {
    action = 'auth_failed';
    outcome = 'denied';
    tags.push('auth', 'auth_failure');
  } else if (
    lower.includes('accepted publickey') ||
    lower.includes('accepted password') ||
    lower.includes('session opened')
  ) {
    action = 'auth_succeeded';
    outcome = 'success';
    tags.push('auth');
  } else if (lower.includes('denied') || lower.includes('blocked')) {
    outcome = 'denied';
  }

  // Linear token scan for "for [invalid user] <actor>" and "from <ip>"
  const tokens = msg.split(/\s+/);
  let actor: string | undefined;
  let srcIp: string | undefined;
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = (tokens[i] ?? '').toLowerCase();
    if (tok === 'for' && !actor && i + 1 < tokens.length) {
      if (
        (tokens[i + 1] ?? '').toLowerCase() === 'invalid' &&
        (tokens[i + 2] ?? '').toLowerCase() === 'user'
      ) {
        actor = cleanText(tokens[i + 3], 120);
      } else {
        actor = cleanText(tokens[i + 1], 120);
      }
    } else if (tok === 'from' && !srcIp && i + 1 < tokens.length) {
      const candidate = (tokens[i + 1] ?? '').replace(/[,;:\]]+$/, '');
      srcIp = normalizeIpAddress(candidate) ?? undefined;
    } else if (tok.startsWith('rhost=') && !srcIp) {
      srcIp = normalizeIpAddress(tok.slice(6)) ?? undefined;
    } else if (tok.startsWith('user=') && !actor) {
      actor = cleanText(tok.slice(5), 120);
    }
  }
  return { actor, src_ip: srcIp, action, outcome, tags };
}

/** Linear-time RFC 5424 & RFC 3164 Syslog parser (zero ReDoS). */
function parseSyslogLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const trimmed = rawLine.trim();
  let pos = 0;
  let severity: Severity = 'info';
  let facility: number | undefined;

  if (trimmed.startsWith('<')) {
    const close = trimmed.indexOf('>');
    if (close < 2 || close > 4) return { ok: false, reason: 'Invalid syslog PRI header.' };
    const priStr = trimmed.slice(1, close);
    if (!/^[0-9]{1,3}$/.test(priStr)) return { ok: false, reason: 'Non-numeric syslog PRI.' };
    const pri = Number.parseInt(priStr, 10);
    if (pri < 0 || pri > 191) return { ok: false, reason: 'Syslog PRI out of 0..191 range.' };
    facility = pri >> 3;
    severity = mapSyslogSeverity(pri & 7);
    pos = close + 1;
  }

  const rest = trimmed.slice(pos);
  const attrs: Record<string, unknown> = {};
  if (facility !== undefined) attrs.syslog_facility = facility;

  // Detect RFC 5424: starts with digit version followed by space
  if (
    rest.length >= 3 &&
    rest.charCodeAt(0) >= 0x31 &&
    rest.charCodeAt(0) <= 0x39 &&
    rest[1] === ' '
  ) {
    const version = rest[0];
    attrs.syslog_rfc = '5424';
    attrs.syslog_version = version;
    const cursorParts: string[] = [];
    let p = 2;
    for (let f = 0; f < 5; f += 1) {
      const sp = rest.indexOf(' ', p);
      if (sp < 0) return { ok: false, reason: 'Truncated RFC 5424 header.' };
      cursorParts.push(rest.slice(p, sp));
      p = sp + 1;
    }
    const [tsStr, hostStr, appStr, procIdStr, msgIdStr] = cursorParts;
    const observedAt =
      (tsStr && tsStr !== '-' ? parseTimestampIso(tsStr) : null) ??
      options.defaultTimestamp ??
      new Date().toISOString();

    // Parse Structured Data: either '-' or one/more '[sdId k="v" ...]' blocks
    let msgStart = p;
    if (rest[p] === '-') {
      msgStart = p + 1;
      if (rest[msgStart] === ' ') msgStart += 1;
    } else if (rest[p] === '[') {
      let cur = p;
      const sd: Record<string, string> = {};
      while (cur < rest.length && rest[cur] === '[') {
        let end = cur + 1;
        let inQuotes = false;
        while (end < rest.length) {
          const c = rest[end];
          if (c === '\\' && inQuotes && end + 1 < rest.length) {
            end += 2;
            continue;
          }
          if (c === '"') inQuotes = !inQuotes;
          else if (c === ']' && !inQuotes) break;
          end += 1;
        }
        if (end >= rest.length || rest[end] !== ']') {
          return { ok: false, reason: 'Unterminated RFC 5424 structured data block.' };
        }
        const block = rest.slice(cur + 1, end);
        const spIdx = block.indexOf(' ');
        if (spIdx > 0) {
          const sdId = stripControlChars(block.slice(0, spIdx), 64);
          let kPos = spIdx + 1;
          while (kPos < block.length) {
            while (kPos < block.length && block[kPos] === ' ') kPos += 1;
            const eq = block.indexOf('="', kPos);
            if (eq < 0) break;
            const k = stripControlChars(block.slice(kPos, eq), 48);
            let vEnd = eq + 2;
            let val = '';
            while (vEnd < block.length && block[vEnd] !== '"') {
              if (block[vEnd] === '\\' && vEnd + 1 < block.length) {
                val += block[vEnd + 1] ?? '';
                vEnd += 2;
              } else {
                val += block[vEnd] ?? '';
                vEnd += 1;
              }
            }
            if (k) sd[`${sdId}.${k}`] = scrubTelemetrySecrets(stripControlChars(val, 256));
            kPos = vEnd + 1;
          }
        }
        cur = end + 1;
      }
      if (Object.keys(sd).length > 0) attrs.structured_data = sd;
      msgStart = cur;
      if (rest[msgStart] === ' ') msgStart += 1;
    }

    const rawMsg = rest.slice(msgStart);
    const auth = extractSyslogAuthSignals(rawMsg);
    const appName = appStr && appStr !== '-' ? cleanText(appStr, 120) : undefined;
    const sourceName = appName ?? options.defaultSourceName ?? 'syslog';
    if (procIdStr && procIdStr !== '-') attrs.proc_id = stripControlChars(procIdStr, 64);
    if (msgIdStr && msgIdStr !== '-') attrs.msg_id = stripControlChars(msgIdStr, 64);

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'syslog',
        source_name: sourceName,
        category: auth.tags.includes('auth') ? 'authentication' : 'system_log',
        action:
          auth.action ??
          (msgIdStr && msgIdStr !== '-' ? cleanText(msgIdStr, 120) : undefined) ??
          'syslog_message',
        outcome: auth.outcome ?? 'logged',
        severity,
        host: hostStr && hostStr !== '-' ? cleanText(hostStr, 255) : undefined,
        actor: auth.actor,
        src_ip: auth.src_ip,
        message: cleanSecretScrubbed(rawMsg, 2000),
        tags: uniqueBounded(['syslog', 'rfc5424', ...auth.tags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([auth.src_ip], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: [],
        attrs,
        raw_digest: buildDigest('syslog', sourceName, rawLine),
      }),
    };
  }

  // RFC 3164: Mmm DD HH:MM:SS HOST TAG[PID]: MSG
  const tokens = rest.trimStart().split(/\s+/);
  if (tokens.length < 5) return { ok: false, reason: 'Malformed RFC 3164 syslog line.' };
  const year = options.defaultYear ?? new Date().getUTCFullYear();
  const observedAt = parseRfc3164Timestamp(tokens[0] ?? '', tokens[1] ?? '', tokens[2] ?? '', year);
  if (!observedAt) return { ok: false, reason: 'Invalid RFC 3164 timestamp.' };

  const host = cleanText(tokens[3], 255);
  // Locate the tag token in original string after host
  const timeToken = tokens[2] ?? '';
  const hostToken = tokens[3] ?? '';
  const timeIdx = rest.indexOf(timeToken);
  const hostIdx = timeIdx >= 0 ? rest.indexOf(hostToken, timeIdx + timeToken.length) : -1;
  const afterHost =
    hostIdx >= 0 ? rest.slice(hostIdx + hostToken.length).trimStart() : tokens.slice(4).join(' ');
  const colonIdx = afterHost.indexOf(':');
  let appName = options.defaultSourceName ?? 'syslog';
  let rawMsg = afterHost;
  if (colonIdx > 0 && colonIdx <= 80) {
    const tagPart = afterHost.slice(0, colonIdx).trim();
    const bracket = tagPart.indexOf('[');
    appName = cleanText(bracket > 0 ? tagPart.slice(0, bracket) : tagPart, 120) ?? appName;
    rawMsg = afterHost.slice(colonIdx + 1).trim();
  }

  const auth = extractSyslogAuthSignals(rawMsg);
  attrs.syslog_rfc = '3164';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'syslog',
      source_name: appName,
      category: auth.tags.includes('auth') ? 'authentication' : 'system_log',
      action: auth.action ?? 'syslog_message',
      outcome: auth.outcome ?? 'logged',
      severity,
      host,
      actor: auth.actor,
      src_ip: auth.src_ip,
      message: cleanSecretScrubbed(rawMsg, 2000),
      tags: uniqueBounded(['syslog', 'rfc3164', ...auth.tags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([auth.src_ip], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: [],
      attrs,
      raw_digest: buildDigest('syslog', appName, rawLine),
    }),
  };
}

function parseCloudAuditObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  // 1. AWS CloudTrail
  if (typeof obj.eventSource === 'string' && typeof obj.eventName === 'string') {
    const observedAt = parseTimestampIso(obj.eventTime) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'CloudTrail event missing eventTime.' };
    const eventName = cleanText(obj.eventName, 120) ?? 'cloudtrail_event';
    const eventSource = cleanText(obj.eventSource, 120) ?? 'aws.cloudtrail';
    const userId = isRecord(obj.userIdentity) ? obj.userIdentity : undefined;
    const identityType = cleanText(userId?.type, 40) ?? '';
    const actor =
      cleanText(userId?.arn, 300) ??
      cleanText(userId?.userName, 300) ??
      cleanText(userId?.principalId, 300) ??
      (identityType || undefined);
    const errorCode = cleanText(obj.errorCode, 120);
    const errorMessage = cleanText(obj.errorMessage, 1000);
    let outcome: SiemOutcome = 'success';
    if (errorCode) {
      const ecLower = errorCode.toLowerCase();
      outcome =
        ecLower.includes('denied') || ecLower.includes('unauthorized') ? 'denied' : 'failure';
    }

    const reqParams = isRecord(obj.requestParameters) ? obj.requestParameters : undefined;
    let target: string | undefined;
    if (Array.isArray(obj.resources) && isRecord(obj.resources[0])) {
      target = cleanText(obj.resources[0].ARN, 500) ?? cleanText(obj.resources[0].accountId, 500);
    }
    target =
      target ??
      cleanText(reqParams?.bucketName, 500) ??
      cleanText(reqParams?.roleName, 500) ??
      cleanText(reqParams?.userName, 500) ??
      cleanText(reqParams?.name, 500);

    const srcIp = normalizeIpAddress(cleanText(obj.sourceIPAddress, 64) ?? '') ?? undefined;
    const tags: string[] = ['cloud_audit', 'aws_cloudtrail'];
    const mitre: string[] = [];
    let severity: Severity = outcome === 'denied' ? 'medium' : 'info';

    if (identityType.toLowerCase() === 'root') {
      tags.push('root_account');
      severity = 'critical';
      mitre.push('T1078.004');
    }
    if (eventName === 'StopLogging' || eventName === 'DeleteTrail' || eventName === 'UpdateTrail') {
      tags.push('audit_tamper', 'defense_evasion');
      severity = 'critical';
      mitre.push('T1562.008');
    }
    if (
      eventName === 'AttachUserPolicy' ||
      eventName === 'AttachRolePolicy' ||
      eventName === 'PutUserPolicy' ||
      eventName === 'PutRolePolicy' ||
      eventName === 'CreateAccessKey' ||
      eventName === 'AddUserToGroup' ||
      eventName === 'UpdateAssumeRolePolicy'
    ) {
      tags.push('iam_escalation', 'privilege_change');
      if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
      mitre.push('T1098');
    }
    if (
      eventName === 'DeletePublicAccessBlock' ||
      eventName === 'PutBucketPolicy' ||
      eventName === 'PutBucketAcl'
    ) {
      const reqStr = JSON.stringify(reqParams ?? {}).toLowerCase();
      if (
        eventName === 'DeletePublicAccessBlock' ||
        reqStr.includes('"principal":"*"') ||
        reqStr.includes('public-read') ||
        reqStr.includes('allusers')
      ) {
        tags.push('public_exposure');
        if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
        mitre.push('T1537');
      }
    }
    if (eventName === 'GetObject') {
      tags.push('storage_read');
    }
    if (eventName === 'ConsoleLogin') {
      tags.push('auth');
    }

    const attrs: Record<string, unknown> = {
      cloud_provider: 'aws',
      event_source: eventSource,
    };
    if (cleanText(obj.awsRegion, 40)) attrs.region = cleanText(obj.awsRegion, 40);
    if (identityType) attrs.identity_type = identityType;
    if (errorCode) attrs.error_code = errorCode;

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'aws_cloudtrail',
        category: eventSource.split('.')[0] || 'cloud_audit',
        action: eventName,
        outcome,
        severity,
        host: cleanText(obj.recipientAccountId, 255) ?? cleanText(obj.awsRegion, 255),
        actor,
        target,
        src_ip: srcIp,
        user_agent: cleanText(obj.userAgent, 512),
        message: cleanSecretScrubbed(errorMessage ?? `${eventSource}:${eventName}`, 2000),
        tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: uniqueBounded(mitre, 24, 32),
        attrs,
        raw_digest: buildDigest('cloud_audit', 'aws_cloudtrail', rawLine),
      }),
    };
  }

  // 2. GCP Cloud Audit
  if (isRecord(obj.protoPayload)) {
    const pp = obj.protoPayload;
    const observedAt = parseTimestampIso(obj.timestamp) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'GCP Audit event missing timestamp.' };
    const methodName = cleanText(pp.methodName, 120) ?? 'gcp_audit_event';
    const serviceName = cleanText(pp.serviceName, 120) ?? 'gcp_audit';
    const authInfo = isRecord(pp.authenticationInfo) ? pp.authenticationInfo : undefined;
    const reqMeta = isRecord(pp.requestMetadata) ? pp.requestMetadata : undefined;
    const status = isRecord(pp.status) ? pp.status : undefined;
    const statusCode = typeof status?.code === 'number' ? status.code : 0;
    const outcome: SiemOutcome =
      statusCode === 0 ? 'success' : statusCode === 7 ? 'denied' : 'failure';
    const srcIp = normalizeIpAddress(cleanText(reqMeta?.callerIp, 64) ?? '') ?? undefined;
    const tags: string[] = ['cloud_audit', 'gcp_audit'];
    const mitre: string[] = [];
    let severity = mapSeverityString(obj.severity, 'info');
    const methodLower = methodName.toLowerCase();
    if (methodLower.includes('setiampolicy')) {
      tags.push('iam_escalation', 'privilege_change');
      const reqStr = JSON.stringify(pp.request ?? {}).toLowerCase();
      if (reqStr.includes('allusers') || reqStr.includes('allauthenticatedusers')) {
        tags.push('public_exposure');
        severity = 'high';
        mitre.push('T1537');
      }
    }
    if (methodLower.includes('storage.objects.get')) tags.push('storage_read');

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'gcp_audit',
        category: serviceName.slice(0, 80),
        action: methodName,
        outcome,
        severity,
        host: cleanText(obj.logName, 255),
        actor: cleanText(authInfo?.principalEmail, 300),
        target: cleanText(pp.resourceName, 500),
        src_ip: srcIp,
        user_agent: cleanText(reqMeta?.callerSuppliedUserAgent, 512),
        message: cleanSecretScrubbed(
          cleanText(status?.message, 1000) ?? `${serviceName}:${methodName}`,
          2000
        ),
        tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: uniqueBounded(mitre, 24, 32),
        attrs: { cloud_provider: 'gcp', service_name: serviceName },
        raw_digest: buildDigest('cloud_audit', 'gcp_audit', rawLine),
      }),
    };
  }

  // 3. Azure Activity Log
  if (obj.operationName !== undefined) {
    const observedAt =
      parseTimestampIso(obj.time) ??
      parseTimestampIso(obj.eventTimestamp) ??
      options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'Azure Activity event missing timestamp.' };
    const opName =
      typeof obj.operationName === 'string'
        ? cleanText(obj.operationName, 120)
        : isRecord(obj.operationName)
          ? cleanText(obj.operationName.value, 120)
          : undefined;
    const action = opName ?? 'azure_activity';
    const resultStr = cleanText(obj.resultType ?? obj.status, 32)?.toLowerCase() ?? '';
    const outcome: SiemOutcome =
      resultStr.includes('success') || resultStr === 'succeeded'
        ? 'success'
        : resultStr.includes('fail')
          ? 'failure'
          : resultStr.includes('deny') || resultStr.includes('forbid')
            ? 'denied'
            : 'unknown';
    const srcIp = normalizeIpAddress(cleanText(obj.callerIpAddress, 64) ?? '') ?? undefined;

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'azure_activity',
        category: cleanText(obj.category, 80) ?? 'azure_activity',
        action,
        outcome,
        severity: mapSeverityString(obj.level, 'info'),
        actor: cleanText(obj.caller, 300),
        target: cleanText(obj.resourceId, 500),
        src_ip: srcIp,
        message: cleanSecretScrubbed(action, 2000),
        tags: ['cloud_audit', 'azure_activity'],
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: [],
        attrs: { cloud_provider: 'azure' },
        raw_digest: buildDigest('cloud_audit', 'azure_activity', rawLine),
      }),
    };
  }

  return { ok: false, reason: 'Unrecognized cloud_audit JSON structure.' };
}

/** Linear-time NGINX/Apache CLF/Combined text parser (zero ReDoS). */
function parseClfWafHttpLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const line = rawLine.trim();
  const sp1 = line.indexOf(' ');
  if (sp1 <= 0) return { ok: false, reason: 'Malformed CLF line.' };
  const srcIp = normalizeIpAddress(line.slice(0, sp1));
  if (!srcIp) return { ok: false, reason: 'Invalid client IP in CLF log.' };

  const bracketOpen = line.indexOf('[', sp1);
  const bracketClose = bracketOpen > 0 ? line.indexOf(']', bracketOpen) : -1;
  if (bracketOpen < 0 || bracketClose < 0) return { ok: false, reason: 'Missing CLF timestamp.' };
  const observedAt = parseClfTimestamp(line.slice(bracketOpen + 1, bracketClose));
  if (!observedAt) return { ok: false, reason: 'Invalid CLF timestamp.' };

  // Extract optional auth user between IP and '['
  const preBracket = line
    .slice(sp1 + 1, bracketOpen)
    .trim()
    .split(/\s+/);
  const userToken = preBracket[1];
  const actor = userToken && userToken !== '-' ? cleanText(userToken, 300) : undefined;

  const q1 = line.indexOf('"', bracketClose);
  const q2 = q1 > 0 ? line.indexOf('"', q1 + 1) : -1;
  if (q1 < 0 || q2 < 0) return { ok: false, reason: 'Missing CLF request line.' };
  const reqParts = line.slice(q1 + 1, q2).split(' ');
  const httpMethod = cleanHttpMethod(reqParts[0]);
  const httpPath = cleanSecretScrubbed(reqParts[1], 1024);

  const afterReq = line.slice(q2 + 1).trim();
  const statusSp = afterReq.indexOf(' ');
  const statusToken = statusSp > 0 ? afterReq.slice(0, statusSp) : afterReq;
  const httpStatus = cleanHttpStatus(statusToken);

  // Extract optional "referer" and "user-agent"
  let userAgent: string | undefined;
  let trailing = '';
  const rq1 = afterReq.indexOf('"');
  if (rq1 >= 0) {
    const rq2 = afterReq.indexOf('"', rq1 + 1);
    const uq1 = rq2 > 0 ? afterReq.indexOf('"', rq2 + 1) : -1;
    const uq2 = uq1 > 0 ? afterReq.indexOf('"', uq1 + 1) : -1;
    if (uq1 > 0 && uq2 > uq1) {
      const uaRaw = afterReq.slice(uq1 + 1, uq2);
      if (uaRaw !== '-') userAgent = cleanText(uaRaw, 512);
      trailing = afterReq.slice(uq2 + 1).trim();
    }
  }

  // Optional trailing waf_action=block waf_rule=rule-123 host=api.example.com
  let wafAction: SiemWafAction | undefined;
  let wafRuleId: string | undefined;
  let host: string | undefined;
  if (trailing.length > 0) {
    for (const kv of trailing.split(/\s+/)) {
      const eq = kv.indexOf('=');
      if (eq <= 0) continue;
      const k = kv.slice(0, eq).toLowerCase();
      const v = kv.slice(eq + 1);
      if (k === 'waf_action') wafAction = normalizeWafAction(v);
      else if (k === 'waf_rule' || k === 'waf_rule_id') wafRuleId = cleanText(v, 200);
      else if (k === 'host') host = cleanText(v, 255);
    }
  }

  const attackTags = classifyHttpAttackTags(httpPath, userAgent);
  let outcome: SiemOutcome = 'success';
  if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
  else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
  else if (
    httpStatus !== undefined &&
    (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
  ) {
    outcome = 'denied';
  } else if (httpStatus !== undefined && httpStatus >= 500) {
    outcome = 'failure';
  }

  let severity: Severity = 'info';
  if (wafAction === 'block' || attackTags.includes('attack')) severity = 'medium';
  if (httpStatus !== undefined && httpStatus >= 500) severity = 'medium';
  if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';

  const sourceName = options.defaultSourceName ?? 'nginx_clf';
  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'waf_http',
      source_name: sourceName,
      category: wafAction ? 'waf' : 'http_access',
      action: wafAction ? `waf_${wafAction}` : 'http_request',
      outcome,
      severity,
      host,
      actor,
      target: httpPath?.slice(0, 500),
      src_ip: srcIp,
      http_method: httpMethod,
      http_path: httpPath,
      http_status: httpStatus,
      waf_action: wafAction,
      waf_rule_id: wafRuleId,
      user_agent: userAgent,
      message: cleanSecretScrubbed(
        `${httpMethod ?? 'HTTP'} ${httpPath ?? '/'} -> ${httpStatus ?? 0}`,
        2000
      ),
      tags: uniqueBounded(['waf_http', 'nginx_clf', ...attackTags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
      attrs: {},
      raw_digest: buildDigest('waf_http', sourceName, rawLine),
    }),
  };
}

function parseWafHttpObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  // 1. AWS WAFv2 JSON
  if (
    typeof obj.webaclId === 'string' ||
    (isRecord(obj.httpRequest) && typeof obj.action === 'string')
  ) {
    const req = isRecord(obj.httpRequest) ? obj.httpRequest : {};
    const observedAt = parseTimestampIso(obj.timestamp) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'AWS WAF event missing timestamp.' };

    let host: string | undefined;
    let userAgent: string | undefined;
    if (Array.isArray(req.headers)) {
      for (const h of req.headers) {
        if (!isRecord(h)) continue;
        const hName = cleanText(h.name, 64)?.toLowerCase();
        if (hName === 'host') host = cleanText(h.value, 255);
        else if (hName === 'user-agent') userAgent = cleanText(h.value, 512);
      }
    }
    const uri = cleanText(req.uri, 1024) ?? '/';
    const args = cleanText(req.args, 512);
    const fullPath = cleanSecretScrubbed(args ? `${uri}?${args}` : uri, 1024);
    const srcIp = normalizeIpAddress(cleanText(req.clientIp, 64) ?? '') ?? undefined;
    const wafAction = normalizeWafAction(obj.action) ?? 'log';
    const ruleId = cleanText(obj.terminatingRuleId, 200);
    const attackTags = classifyHttpAttackTags(fullPath, userAgent);
    const outcome: SiemOutcome =
      wafAction === 'block' || wafAction === 'rate_limit'
        ? 'blocked'
        : wafAction === 'count' || wafAction === 'log'
          ? 'logged'
          : wafAction === 'challenge'
            ? 'denied'
            : 'success';
    const severity: Severity =
      attackTags.includes('rce') || attackTags.includes('sqli')
        ? 'high'
        : wafAction === 'block' || wafAction === 'challenge' || attackTags.includes('attack')
          ? 'medium'
          : 'info';
    const sourceName = options.defaultSourceName ?? 'aws_waf';

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'waf_http',
        source_name: sourceName,
        category: 'waf',
        action: `waf_${wafAction}`,
        outcome,
        severity,
        host,
        target: fullPath?.slice(0, 500),
        src_ip: srcIp,
        src_country: cleanCountry(req.country),
        http_method: cleanHttpMethod(req.httpMethod),
        http_path: fullPath,
        http_status: wafAction === 'block' ? 403 : cleanHttpStatus(obj.httpStatus),
        waf_action: wafAction,
        waf_rule_id: ruleId,
        user_agent: userAgent,
        message: cleanSecretScrubbed(
          `AWS WAF ${wafAction} ${ruleId ?? ''} ${fullPath ?? '/'}`,
          2000
        ),
        tags: uniqueBounded(['waf_http', 'aws_waf', ...attackTags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
        attrs: { webacl_id: cleanText(obj.webaclId, 256) ?? '' },
        raw_digest: buildDigest('waf_http', sourceName, rawLine),
      }),
    };
  }

  // 2. Cloudflare Firewall / HTTP JSON
  if (
    typeof obj.RayID === 'string' ||
    typeof obj.ClientIP === 'string' ||
    obj.EdgeResponseStatus !== undefined
  ) {
    const observedAt =
      parseTimestampIso(obj.EdgeStartTimestamp) ??
      parseTimestampIso(obj.Timestamp) ??
      parseTimestampIso(obj.Datetime) ??
      options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'Cloudflare WAF event missing timestamp.' };

    const srcIp = normalizeIpAddress(cleanText(obj.ClientIP, 64) ?? '') ?? undefined;
    const httpPath = cleanSecretScrubbed(
      cleanText(obj.ClientRequestURI, 1024) ?? cleanText(obj.ClientRequestPath, 1024),
      1024
    );
    const httpMethod = cleanHttpMethod(obj.ClientRequestMethod);
    const httpStatus = cleanHttpStatus(obj.EdgeResponseStatus);
    const userAgent = cleanText(obj.ClientRequestUserAgent, 512);
    const fwActions = Array.isArray(obj.FirewallMatchesActions) ? obj.FirewallMatchesActions : [];
    const fwRules = Array.isArray(obj.FirewallMatchesRuleIDs) ? obj.FirewallMatchesRuleIDs : [];
    const wafAction = normalizeWafAction(obj.Action ?? fwActions[0]);
    const wafRuleId = cleanText(obj.RuleID ?? fwRules[0], 200);
    const ja3 = cleanText(obj.JA3Hash, 64)?.toLowerCase();
    const attackTags = classifyHttpAttackTags(httpPath, userAgent);

    let outcome: SiemOutcome = 'success';
    if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
    else if (wafAction === 'challenge') outcome = 'denied';
    else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
    else if (httpStatus !== undefined && httpStatus >= 500) outcome = 'failure';
    else if (
      httpStatus !== undefined &&
      (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
    ) {
      outcome = 'denied';
    }

    let severity: Severity = 'info';
    if (
      wafAction === 'block' ||
      attackTags.includes('attack') ||
      (httpStatus !== undefined && httpStatus >= 500)
    ) {
      severity = 'medium';
    }
    if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';

    const attrs: Record<string, unknown> = {};
    if (cleanText(obj.RayID, 64)) attrs.ray_id = cleanText(obj.RayID, 64);
    if (ja3 && JA3_HEX_PATTERN.test(ja3)) attrs.ja3 = ja3;
    const sourceName = options.defaultSourceName ?? 'cloudflare_waf';

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'waf_http',
        source_name: sourceName,
        category: wafAction ? 'waf' : 'http_access',
        action: wafAction ? `waf_${wafAction}` : 'http_request',
        outcome,
        severity,
        host: cleanText(obj.ClientRequestHost, 255),
        target: httpPath?.slice(0, 500),
        src_ip: srcIp,
        src_country: cleanCountry(obj.ClientCountry),
        http_method: httpMethod,
        http_path: httpPath,
        http_status: httpStatus,
        waf_action: wafAction,
        waf_rule_id: wafRuleId,
        user_agent: userAgent,
        message: cleanSecretScrubbed(
          `Cloudflare ${wafAction ?? 'http'} ${httpMethod ?? ''} ${httpPath ?? '/'} (${httpStatus ?? 0})`,
          2000
        ),
        tags: uniqueBounded(['waf_http', 'cloudflare', ...attackTags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded(
          [srcIp, ja3 && JA3_HEX_PATTERN.test(ja3) ? `ja3:${ja3}` : undefined],
          SIEM_MAX_INDICATORS,
          256
        ),
        mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
        attrs,
        raw_digest: buildDigest('waf_http', sourceName, rawLine),
      }),
    };
  }

  // 3. NGINX JSON access / WAF log
  const observedAt =
    parseTimestampIso(obj.time_iso8601) ??
    parseTimestampIso(obj.timestamp) ??
    parseTimestampIso(obj.time) ??
    options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'NGINX JSON event missing timestamp.' };

  const srcIp =
    normalizeIpAddress(cleanText(obj.remote_addr ?? obj.client_ip, 64) ?? '') ?? undefined;
  const httpPath = cleanSecretScrubbed(
    cleanText(obj.request_uri ?? obj.uri ?? obj.path, 1024),
    1024
  );
  const httpMethod = cleanHttpMethod(obj.request_method ?? obj.method);
  const httpStatus = cleanHttpStatus(obj.status ?? obj.http_status);
  const userAgent = cleanText(obj.http_user_agent ?? obj.user_agent, 512);
  const wafAction = normalizeWafAction(obj.waf_action);
  const wafRuleId = cleanText(obj.waf_rule_id, 200);
  const attackTags = classifyHttpAttackTags(httpPath, userAgent);

  let outcome: SiemOutcome = 'success';
  if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
  else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
  else if (httpStatus !== undefined && httpStatus >= 500) outcome = 'failure';
  else if (
    httpStatus !== undefined &&
    (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
  ) {
    outcome = 'denied';
  }

  let severity: Severity = 'info';
  if (
    wafAction === 'block' ||
    attackTags.includes('attack') ||
    (httpStatus !== undefined && httpStatus >= 500)
  ) {
    severity = 'medium';
  }
  if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';
  const sourceName = options.defaultSourceName ?? 'nginx_json';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'waf_http',
      source_name: sourceName,
      category: wafAction ? 'waf' : 'http_access',
      action: wafAction ? `waf_${wafAction}` : 'http_request',
      outcome,
      severity,
      host: cleanText(obj.host ?? obj.server_name, 255),
      actor: cleanText(obj.remote_user, 300),
      target: httpPath?.slice(0, 500),
      src_ip: srcIp,
      src_country: cleanCountry(obj.country ?? obj.src_country),
      http_method: httpMethod,
      http_path: httpPath,
      http_status: httpStatus,
      waf_action: wafAction,
      waf_rule_id: wafRuleId,
      user_agent: userAgent,
      message: cleanSecretScrubbed(
        `${httpMethod ?? 'HTTP'} ${httpPath ?? '/'} -> ${httpStatus ?? 0}`,
        2000
      ),
      tags: uniqueBounded(['waf_http', 'nginx_json', ...attackTags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
      attrs: {},
      raw_digest: buildDigest('waf_http', sourceName, rawLine),
    }),
  };
}

function parseK8sAuditObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  const observedAt =
    parseTimestampIso(obj.requestReceivedTimestamp) ??
    parseTimestampIso(obj.stageTimestamp) ??
    options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'Kubernetes audit event missing timestamp.' };

  const verb = cleanText(obj.verb, 32)?.toLowerCase() ?? 'unknown';
  const objRef = isRecord(obj.objectRef) ? obj.objectRef : undefined;
  const ns = cleanText(objRef?.namespace, 128);
  const resource = cleanText(objRef?.resource, 80)?.toLowerCase() ?? 'resource';
  const subresource = cleanText(objRef?.subresource, 64)?.toLowerCase();
  const objName = cleanText(objRef?.name, 200);
  const resourcePath = subresource ? `${resource}/${subresource}` : resource;
  const action = cleanText(`${verb}:${resourcePath}`, 120) ?? verb;
  const target = cleanText([ns, resourcePath, objName].filter(Boolean).join('/'), 500);

  const userObj = isRecord(obj.user) ? obj.user : undefined;
  const impUser = isRecord(obj.impersonatedUser) ? obj.impersonatedUser : undefined;
  const actor = cleanText(impUser?.username, 300) ?? cleanText(userObj?.username, 300);

  const sourceIps = Array.isArray(obj.sourceIPs) ? obj.sourceIPs : [];
  const srcIp = normalizeIpAddress(cleanText(sourceIps[0], 64) ?? '') ?? undefined;
  const respStatus = isRecord(obj.responseStatus) ? obj.responseStatus : undefined;
  const httpStatus = cleanHttpStatus(respStatus?.code);
  const outcome: SiemOutcome =
    httpStatus === undefined
      ? 'unknown'
      : httpStatus < 400
        ? 'success'
        : httpStatus === 401 || httpStatus === 403
          ? 'denied'
          : 'failure';

  const tags: string[] = ['k8s_audit'];
  const mitre: string[] = [];
  let severity: Severity = outcome === 'denied' ? 'medium' : 'info';

  if (ns) tags.push(`ns:${ns.slice(0, 48)}`);
  if (resourcePath === 'pods/exec' || resourcePath === 'pods/attach') {
    tags.push('k8s_pod_exec');
    severity = ns === 'prod' || ns === 'production' || ns === 'kube-system' ? 'high' : 'medium';
    mitre.push('T1609');
  }
  if (resource === 'secrets' && (verb === 'get' || verb === 'list')) {
    tags.push('k8s_secret_read');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) severity = 'medium';
    mitre.push('T1552.007');
  }
  const reqObjStr = isRecord(obj.requestObject)
    ? JSON.stringify(obj.requestObject).toLowerCase()
    : '';
  if (
    resource === 'clusterrolebindings' &&
    (verb === 'create' || verb === 'update' || verb === 'patch') &&
    (reqObjStr.includes('cluster-admin') || (objName ?? '').toLowerCase().includes('cluster-admin'))
  ) {
    tags.push('k8s_cluster_admin_binding', 'privilege_change');
    severity = 'critical';
    mitre.push('T1098', 'T1609');
  }
  if (actor === 'system:anonymous') {
    tags.push('k8s_anonymous');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
  }

  const attrs: Record<string, unknown> = {
    k8s_verb: verb,
    k8s_resource: resourcePath,
  };
  if (ns) attrs.k8s_namespace = ns;
  if (objName) attrs.k8s_object_name = objName;
  if (cleanText(obj.auditID, 128)) attrs.audit_id = cleanText(obj.auditID, 128);
  const sourceName = options.defaultSourceName ?? 'k8s_apiserver';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'k8s_audit',
      source_name: sourceName,
      category: 'k8s_audit',
      action,
      outcome,
      severity,
      host: cleanText(obj.host, 255) ?? ns,
      actor,
      target,
      src_ip: srcIp,
      http_path: cleanSecretScrubbed(obj.requestURI, 1024),
      http_status: httpStatus,
      user_agent: cleanText(obj.userAgent, 512),
      message: cleanSecretScrubbed(
        `k8s ${action} ${target ?? ''} by ${actor ?? 'unknown'} (${httpStatus ?? 0})`,
        2000
      ),
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('k8s_audit', sourceName, rawLine),
    }),
  };
}

/** Parses one raw SIEM line (OCSF, CEF, Syslog, Cloud Audit, WAF/HTTP, or K8s Audit) in O(n) linear time. */
export function parseSiemLine(
  rawLine: string,
  options: SiemParseOptions = {}
): SiemParseLineResult {
  if (typeof rawLine !== 'string') {
    return { ok: false, reason: 'SIEM line must be a string.' };
  }
  const byteLen = Buffer.byteLength(rawLine, 'utf8');
  if (byteLen === 0) return { ok: false, reason: 'Empty SIEM line.' };
  if (byteLen > SIEM_MAX_LINE_BYTES) {
    return { ok: false, reason: `SIEM line exceeds ${SIEM_MAX_LINE_BYTES} byte limit.` };
  }

  const format = options.formatHint ?? detectSiemFormat(rawLine);
  if (!format) return { ok: false, reason: 'Unable to detect supported SIEM log format.' };

  if (format === 'cef') return parseCefLine(rawLine, options);
  if (format === 'syslog') return parseSyslogLine(rawLine, options);

  const trimmed = rawLine.trim();
  if (format === 'waf_http' && !trimmed.startsWith('{')) {
    return parseClfWafHttpLine(trimmed, options);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, reason: `Malformed JSON for ${format} SIEM event.` };
  }
  if (!isRecord(parsed))
    return { ok: false, reason: `Expected JSON object for ${format} SIEM event.` };

  switch (format) {
    case 'ocsf':
      return parseOcsfObject(parsed, trimmed, options);
    case 'cloud_audit':
      return parseCloudAuditObject(parsed, trimmed, options);
    case 'waf_http':
      return parseWafHttpObject(parsed, trimmed, options);
    case 'k8s_audit':
      return parseK8sAuditObject(parsed, trimmed, options);
  }
}

export interface SiemBatchParseResult {
  readonly events: NormalizedSiemEvent[];
  readonly rejected: { readonly index: number; readonly reason: string }[];
  readonly stats: {
    readonly total_lines: number;
    readonly parsed_count: number;
    readonly rejected_count: number;
    readonly duplicate_count: number;
    readonly by_source_type: Record<string, number>;
  };
}

/**
 * Parses a high-volume NDJSON string, JSON array/CloudTrail Records envelope, or string array
 * with strict size/line bounds and deterministic SHA-256 deduplication.
 */
export function parseSiemBatch(
  input: string | readonly string[],
  options: SiemParseOptions & { maxLines?: number } = {}
): SiemBatchParseResult {
  const maxLines = Math.min(options.maxLines ?? SIEM_MAX_BATCH_LINES, SIEM_MAX_BATCH_LINES);
  let rawLines: string[] = [];

  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > SIEM_MAX_BATCH_BYTES) {
      return {
        events: [],
        rejected: [{ index: 0, reason: `SIEM batch exceeds ${SIEM_MAX_BATCH_BYTES} byte limit.` }],
        stats: {
          total_lines: 0,
          parsed_count: 0,
          rejected_count: 1,
          duplicate_count: 0,
          by_source_type: {},
        },
      };
    }
    const trimmed = input.trim();
    if (trimmed.startsWith('[')) {
      try {
        const arr: unknown = JSON.parse(trimmed);
        if (Array.isArray(arr)) {
          rawLines = arr.slice(0, maxLines + 1).map((item) => JSON.stringify(item));
        }
      } catch {
        rawLines = input.split(/\r?\n/);
      }
    } else if (trimmed.startsWith('{') && !trimmed.includes('\n')) {
      try {
        const envelope: unknown = JSON.parse(trimmed);
        if (isRecord(envelope) && Array.isArray(envelope.Records)) {
          rawLines = envelope.Records.slice(0, maxLines + 1).map((item) => JSON.stringify(item));
        } else {
          rawLines = [trimmed];
        }
      } catch {
        rawLines = [trimmed];
      }
    } else {
      rawLines = input.split(/\r?\n/);
    }
  } else {
    rawLines = [...input];
  }

  const nonEmptyLines = rawLines.filter((line) => line.trim().length > 0);
  const events: NormalizedSiemEvent[] = [];
  const rejected: { index: number; reason: string }[] = [];
  const bySourceType: Record<string, number> = {};
  const seen = new Set<string>();
  let duplicateCount = 0;

  const limit = Math.min(nonEmptyLines.length, maxLines);
  for (let i = 0; i < limit; i += 1) {
    const line = nonEmptyLines[i] ?? '';
    const res = parseSiemLine(line, options);
    if (!res.ok) {
      rejected.push({ index: i, reason: res.reason });
      continue;
    }
    const dedupeKey = `${res.event.observed_at}:${res.event.raw_digest}`;
    if (seen.has(dedupeKey)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(dedupeKey);
    events.push(res.event);
    bySourceType[res.event.source_type] = (bySourceType[res.event.source_type] ?? 0) + 1;
  }

  if (nonEmptyLines.length > limit) {
    rejected.push({
      index: limit,
      reason: `Batch exceeded maximum of ${maxLines} events; trailing lines truncated.`,
    });
  }

  return {
    events,
    rejected,
    stats: {
      total_lines: nonEmptyLines.length,
      parsed_count: events.length,
      rejected_count: rejected.length,
      duplicate_count: duplicateCount,
      by_source_type: bySourceType,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Fast Declarative Sigma-Style Streaming SIEM Rule Engine (Zero Regex)
// ---------------------------------------------------------------------------

export const SIEM_RULE_FIELDS = [
  'source_type',
  'source_name',
  'category',
  'action',
  'outcome',
  'severity',
  'host',
  'actor',
  'target',
  'src_ip',
  'dest_ip',
  'src_country',
  'http_method',
  'http_path',
  'http_status',
  'waf_action',
  'waf_rule_id',
  'user_agent',
  'message',
  'tags',
  'indicators',
  'mitre_techniques',
] as const;
export type SiemRuleBaseField = (typeof SIEM_RULE_FIELDS)[number];

const siemRuleFieldSchema = z.string().refine((val) => {
  if ((SIEM_RULE_FIELDS as readonly string[]).includes(val)) return true;
  if (val.startsWith('attrs.')) {
    const attrKey = val.slice('attrs.'.length);
    if (FORBIDDEN_PROTO_KEYS.has(attrKey)) return false;
    return ATTR_KEY_PATTERN.test(attrKey);
  }
  return false;
}, 'Unknown SIEM rule field.');

export const SIEM_CONDITION_OPERATORS = [
  'equals',
  'in',
  'prefix',
  'suffix',
  'contains',
  'cidr',
  'gt',
  'gte',
  'lt',
  'lte',
  'exists',
] as const;

const scalarValueSchema = z.union([z.string().max(300), z.number().finite(), z.boolean()]);

export const siemConditionSchema = z
  .strictObject({
    field: siemRuleFieldSchema,
    equals: scalarValueSchema.optional(),
    in: z
      .array(z.union([z.string().max(300), z.number().finite()]))
      .min(1)
      .max(100)
      .optional(),
    prefix: z.string().min(1).max(300).optional(),
    suffix: z.string().min(1).max(300).optional(),
    contains: z.string().min(1).max(300).optional(),
    cidr: z
      .union([
        z.string().refine((c) => parseCidr(c) !== null, 'Invalid CIDR block.'),
        z
          .array(z.string().refine((c) => parseCidr(c) !== null, 'Invalid CIDR block.'))
          .min(1)
          .max(32),
      ])
      .optional(),
    gt: z.number().finite().optional(),
    gte: z.number().finite().optional(),
    lt: z.number().finite().optional(),
    lte: z.number().finite().optional(),
    exists: z.boolean().optional(),
    case_insensitive: z.boolean().optional(),
    negate: z.boolean().optional(),
  })
  .refine(
    (c) => SIEM_CONDITION_OPERATORS.filter((op) => c[op] !== undefined).length === 1,
    'Specify exactly one comparison operator per SIEM condition.'
  );

export type SiemRuleCondition = z.output<typeof siemConditionSchema>;

const siemPredicateBlockSchema = z.strictObject({
  where: z.array(siemConditionSchema).max(24).default([]),
  any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
});

export const siemRuleDefinitionSchema = z.discriminatedUnion('mode', [
  z.strictObject({
    mode: z.literal('single'),
    where: z.array(siemConditionSchema).min(1).max(24),
    any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
  }),
  z.strictObject({
    mode: z.literal('threshold'),
    where: z.array(siemConditionSchema).min(1).max(24),
    any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
    group_by: z.array(siemRuleFieldSchema).min(1).max(3),
    window_seconds: z.int().min(1).max(86_400),
    threshold: z.int().min(1).max(100_000),
    distinct_field: siemRuleFieldSchema.optional(),
    distinct_threshold: z.int().min(1).max(100_000).optional(),
  }),
  z.strictObject({
    mode: z.literal('sequence'),
    group_by: z.array(siemRuleFieldSchema).min(1).max(3),
    window_seconds: z.int().min(1).max(86_400),
    steps: z
      .array(
        siemPredicateBlockSchema.extend({
          min_count: z.int().min(1).max(10_000).default(1),
        })
      )
      .min(2)
      .max(5),
  }),
]);

export type SiemRuleDefinition = z.output<typeof siemRuleDefinitionSchema>;

export const siemCorrelationRuleInputSchema = z.strictObject({
  rule_key: z.string().regex(RULE_KEY_PATTERN),
  title: z.string().min(1).max(200),
  description: z.string().min(1).max(2000),
  severity: z.enum(SEVERITIES),
  enabled: z.boolean().default(true),
  builtin: z.boolean().default(false),
  mitre_techniques: z.array(z.string().min(1).max(32)).max(16).default([]),
  definition: siemRuleDefinitionSchema,
});

export type SiemCorrelationRuleInput = z.input<typeof siemCorrelationRuleInputSchema>;
export type SiemCorrelationRule = z.output<typeof siemCorrelationRuleInputSchema>;

type CompiledPredicate = (event: NormalizedSiemEvent) => boolean;

export interface CompiledSiemRule {
  readonly rule: SiemCorrelationRule;
  readonly matchSingle?: CompiledPredicate | undefined;
  readonly matchSteps?:
    readonly { readonly predicate: CompiledPredicate; readonly minCount: number }[] | undefined;
}

function getEventField(event: NormalizedSiemEvent, field: string): unknown {
  if (field.startsWith('attrs.')) {
    const attrKey = field.slice('attrs.'.length);
    if (FORBIDDEN_PROTO_KEYS.has(attrKey)) return undefined;
    return Object.hasOwn(event.attrs, attrKey) ? event.attrs[attrKey] : undefined;
  }
  switch (field as SiemRuleBaseField) {
    case 'source_type':
      return event.source_type;
    case 'source_name':
      return event.source_name;
    case 'category':
      return event.category;
    case 'action':
      return event.action;
    case 'outcome':
      return event.outcome;
    case 'severity':
      return event.severity;
    case 'host':
      return event.host;
    case 'actor':
      return event.actor;
    case 'target':
      return event.target;
    case 'src_ip':
      return event.src_ip;
    case 'dest_ip':
      return event.dest_ip;
    case 'src_country':
      return event.src_country;
    case 'http_method':
      return event.http_method;
    case 'http_path':
      return event.http_path;
    case 'http_status':
      return event.http_status;
    case 'waf_action':
      return event.waf_action;
    case 'waf_rule_id':
      return event.waf_rule_id;
    case 'user_agent':
      return event.user_agent;
    case 'message':
      return event.message;
    case 'tags':
      return event.tags;
    case 'indicators':
      return event.indicators;
    case 'mitre_techniques':
      return event.mitre_techniques;
  }
}

function compileCondition(cond: SiemRuleCondition): CompiledPredicate {
  const ci = cond.case_insensitive ?? true;
  const negate = cond.negate ?? false;
  const field = cond.field;

  const evalAtom = (value: unknown): boolean => {
    if (cond.exists !== undefined) {
      const present =
        value !== undefined &&
        value !== null &&
        value !== '' &&
        !(Array.isArray(value) && value.length === 0);
      return present === cond.exists;
    }
    if (value === undefined || value === null) return false;

    if (Array.isArray(value)) {
      return value.some((item) => evalAtom(item));
    }

    if (cond.equals !== undefined) {
      if (typeof value === 'string' && typeof cond.equals === 'string') {
        return ci ? value.toLowerCase() === cond.equals.toLowerCase() : value === cond.equals;
      }
      return value === cond.equals;
    }

    if (cond.in !== undefined) {
      if (typeof value === 'string') {
        const cmp = ci ? value.toLowerCase() : value;
        return cond.in.some((item) =>
          typeof item === 'string' ? (ci ? item.toLowerCase() === cmp : item === cmp) : false
        );
      }
      if (typeof value === 'number') {
        return cond.in.some((item) => item === value);
      }
      return false;
    }

    if (cond.prefix !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().startsWith(cond.prefix.toLowerCase())
        : value.startsWith(cond.prefix);
    }

    if (cond.suffix !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().endsWith(cond.suffix.toLowerCase())
        : value.endsWith(cond.suffix);
    }

    if (cond.contains !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().includes(cond.contains.toLowerCase())
        : value.includes(cond.contains);
    }

    if (cond.cidr !== undefined && typeof value === 'string') {
      const cidrs = (Array.isArray(cond.cidr) ? cond.cidr : [cond.cidr])
        .map((c) => parseCidr(c))
        .filter((c): c is ParsedCidr => c !== null);
      return cidrs.some((cidr) => ipMatchesCidr(value, cidr));
    }

    if (typeof value === 'number') {
      if (cond.gt !== undefined) return value > cond.gt;
      if (cond.gte !== undefined) return value >= cond.gte;
      if (cond.lt !== undefined) return value < cond.lt;
      if (cond.lte !== undefined) return value <= cond.lte;
    }

    return false;
  };

  // Pre-compile CIDR blocks and sets once for fast streaming evaluation
  if (cond.cidr !== undefined) {
    const cidrs = (Array.isArray(cond.cidr) ? cond.cidr : [cond.cidr])
      .map((c) => parseCidr(c))
      .filter((c): c is ParsedCidr => c !== null);
    return (event) => {
      const val = getEventField(event, field);
      const hit =
        typeof val === 'string'
          ? cidrs.some((c) => ipMatchesCidr(val, c))
          : Array.isArray(val)
            ? val.some(
                (item) => typeof item === 'string' && cidrs.some((c) => ipMatchesCidr(item, c))
              )
            : false;
      return negate ? !hit : hit;
    };
  }

  return (event) => {
    const hit = evalAtom(getEventField(event, field));
    return negate ? !hit : hit;
  };
}

function compilePredicateBlock(
  where: readonly SiemRuleCondition[],
  anyOf?: readonly (readonly SiemRuleCondition[])[]
): CompiledPredicate {
  const andPreds = where.map(compileCondition);
  const orGroups = anyOf?.map((group) => group.map(compileCondition));
  return (event) => {
    for (const p of andPreds) {
      if (!p(event)) return false;
    }
    if (orGroups && orGroups.length > 0) {
      return orGroups.some((group) => group.every((p) => p(event)));
    }
    return true;
  };
}

/** Validates and compiles a declarative Sigma-style SIEM rule into an O(1)-per-condition matcher. */
export function compileSiemRule(input: SiemCorrelationRuleInput): CompiledSiemRule {
  const rule = siemCorrelationRuleInputSchema.parse(input);
  if (rule.definition.mode === 'single' || rule.definition.mode === 'threshold') {
    return {
      rule,
      matchSingle: compilePredicateBlock(rule.definition.where, rule.definition.any_of),
    };
  }
  return {
    rule,
    matchSteps: rule.definition.steps.map((step) => ({
      predicate: compilePredicateBlock(step.where, step.any_of),
      minCount: step.min_count,
    })),
  };
}

export interface SiemRuleMatch {
  readonly fingerprint: string;
  readonly rule_key: string;
  readonly title: string;
  readonly severity: Severity;
  readonly mitre_techniques: readonly string[];
  readonly group_key: string;
  readonly event_count: number;
  readonly distinct_count?: number | undefined;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
  readonly matched_digests: readonly string[];
  readonly summary: string;
  readonly evidence: Record<string, unknown>;
}

function fieldValueToKey(val: unknown): string | null {
  if (val === undefined || val === null || val === '') return null;
  if (typeof val === 'string') return val.toLowerCase();
  if (typeof val === 'number' || typeof val === 'boolean') return String(val).toLowerCase();
  if (Array.isArray(val)) {
    const joined = val
      .map((item) =>
        typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean'
          ? String(item)
          : ''
      )
      .filter((s) => s.length > 0)
      .join(',');
    return joined.length > 0 ? joined.toLowerCase() : null;
  }
  return null;
}

function computeGroupKey(event: NormalizedSiemEvent, fields: readonly string[]): string | null {
  const parts: string[] = [];
  for (const f of fields) {
    const str = fieldValueToKey(getEventField(event, f));
    if (str === null) return null;
    parts.push(`${f}=${str}`);
  }
  return parts.join('|');
}

/** Evaluates compiled single, sliding-window threshold/distinct, and cross-source sequence rules. */
export function evaluateSiemRules(
  events: readonly NormalizedSiemEvent[],
  compiledRules: readonly CompiledSiemRule[]
): SiemRuleMatch[] {
  if (events.length === 0 || compiledRules.length === 0) return [];

  const timed = events
    .map((event) => ({ event, ms: Date.parse(event.observed_at) }))
    .filter((entry) => !Number.isNaN(entry.ms))
    .sort((a, b) => a.ms - b.ms);

  const matches: SiemRuleMatch[] = [];

  for (const compiled of compiledRules) {
    const { rule } = compiled;
    if (!rule.enabled) continue;
    const def = rule.definition;

    if (def.mode === 'single' && compiled.matchSingle) {
      for (const { event } of timed) {
        if (!compiled.matchSingle(event)) continue;
        const groupKey =
          event.actor ??
          event.src_ip ??
          event.host ??
          event.target ??
          event.raw_digest.slice(0, 12);
        const fp = sha256LengthPrefixed(['siem_rule', rule.rule_key, groupKey, event.raw_digest]);
        matches.push({
          fingerprint: fp,
          rule_key: rule.rule_key,
          title: rule.title,
          severity: rule.severity,
          mitre_techniques: rule.mitre_techniques,
          group_key: groupKey,
          event_count: 1,
          first_seen_at: event.observed_at,
          last_seen_at: event.observed_at,
          matched_digests: [event.raw_digest],
          summary: `${rule.title}: ${event.source_type}/${event.action} on ${groupKey}.`,
          evidence: {
            source_type: event.source_type,
            action: event.action,
            host: event.host ?? null,
            actor: event.actor ?? null,
            src_ip: event.src_ip ?? null,
            target: event.target ?? null,
          },
        });
      }
      continue;
    }

    if (def.mode === 'threshold' && compiled.matchSingle) {
      const byGroup = new Map<string, { event: NormalizedSiemEvent; ms: number }[]>();
      for (const entry of timed) {
        if (!compiled.matchSingle(entry.event)) continue;
        const gKey = computeGroupKey(entry.event, def.group_by);
        if (!gKey) continue;
        let bucket = byGroup.get(gKey);
        if (!bucket) {
          bucket = [];
          byGroup.set(gKey, bucket);
        }
        bucket.push(entry);
      }

      const windowMs = def.window_seconds * 1000;
      for (const [gKey, bucket] of byGroup) {
        let left = 0;
        const distinctCounts = new Map<string, number>();
        let bestWindow: {
          start: number;
          end: number;
          count: number;
          distinct: number;
        } | null = null;

        for (let right = 0; right < bucket.length; right += 1) {
          const rightEntry = bucket[right];
          if (!rightEntry) continue;
          if (def.distinct_field) {
            const ds = fieldValueToKey(getEventField(rightEntry.event, def.distinct_field));
            if (ds !== null) {
              distinctCounts.set(ds, (distinctCounts.get(ds) ?? 0) + 1);
            }
          }
          while (left < right) {
            const leftEntry = bucket[left];
            if (!leftEntry || rightEntry.ms - leftEntry.ms <= windowMs) break;
            if (def.distinct_field) {
              const ds = fieldValueToKey(getEventField(leftEntry.event, def.distinct_field));
              if (ds !== null) {
                const rem = (distinctCounts.get(ds) ?? 1) - 1;
                if (rem <= 0) distinctCounts.delete(ds);
                else distinctCounts.set(ds, rem);
              }
            }
            left += 1;
          }

          const count = right - left + 1;
          const distinct = def.distinct_field ? distinctCounts.size : count;
          const countMet = count >= def.threshold;
          const distinctMet =
            def.distinct_threshold === undefined || distinct >= def.distinct_threshold;

          if (countMet && distinctMet) {
            if (
              !bestWindow ||
              count > bestWindow.count ||
              (count === bestWindow.count && distinct > bestWindow.distinct)
            ) {
              bestWindow = { start: left, end: right, count, distinct };
            }
          }
        }

        if (bestWindow) {
          const slice = bucket.slice(bestWindow.start, bestWindow.end + 1);
          const first = slice[0]?.event;
          const last = slice[slice.length - 1]?.event;
          if (!first || !last) continue;
          const fp = sha256LengthPrefixed([
            'siem_rule',
            rule.rule_key,
            gKey,
            first.observed_at.slice(0, 13),
          ]);
          matches.push({
            fingerprint: fp,
            rule_key: rule.rule_key,
            title: rule.title,
            severity: rule.severity,
            mitre_techniques: rule.mitre_techniques,
            group_key: gKey,
            event_count: bestWindow.count,
            distinct_count: def.distinct_field ? bestWindow.distinct : undefined,
            first_seen_at: first.observed_at,
            last_seen_at: last.observed_at,
            matched_digests: slice.slice(0, 25).map((e) => e.event.raw_digest),
            summary: `${rule.title}: ${bestWindow.count} matching events${def.distinct_field ? ` (${bestWindow.distinct} distinct ${def.distinct_field})` : ''} for ${gKey} within ${def.window_seconds}s.`,
            evidence: {
              group_key: gKey,
              window_seconds: def.window_seconds,
              count: bestWindow.count,
              distinct_count: def.distinct_field ? bestWindow.distinct : null,
            },
          });
        }
      }
      continue;
    }

    if (def.mode === 'sequence' && compiled.matchSteps) {
      const steps = compiled.matchSteps;
      const numSteps = steps.length;
      const byGroup = new Map<
        string,
        {
          readonly entries: { event: NormalizedSiemEvent; ms: number; stepMask: number }[];
          readonly stepCounts: number[];
        }
      >();
      for (const entry of timed) {
        const gKey = computeGroupKey(entry.event, def.group_by);
        if (!gKey) continue;
        let stepMask = 0;
        for (let s = 0; s < numSteps; s += 1) {
          if (steps[s]!.predicate(entry.event)) {
            stepMask |= 1 << s;
          }
        }
        if (stepMask === 0) continue;
        let bucket = byGroup.get(gKey);
        if (!bucket) {
          bucket = { entries: [], stepCounts: new Array<number>(numSteps).fill(0) };
          byGroup.set(gKey, bucket);
        }
        bucket.entries.push({ event: entry.event, ms: entry.ms, stepMask });
        for (let s = 0; s < numSteps; s += 1) {
          if ((stepMask & (1 << s)) !== 0) {
            bucket.stepCounts[s] = (bucket.stepCounts[s] ?? 0) + 1;
          }
        }
      }

      const windowMs = def.window_seconds * 1000;
      interface StepCompletion {
        readonly startMs: number;
        readonly step: number;
        readonly endMatchPos: number;
        readonly prev: StepCompletion | null;
      }
      interface StepMatchRecord {
        readonly entry: { event: NormalizedSiemEvent; ms: number };
        readonly prevBest: StepCompletion | null;
      }

      for (const [gKey, bucket] of byGroup) {
        // Fast-path skip: if any required step lacks minCount matches in the bucket,
        // no valid sequence can exist in this group.
        let feasible = true;
        for (let s = 0; s < numSteps; s += 1) {
          if ((bucket.stepCounts[s] ?? 0) < steps[s]!.minCount) {
            feasible = false;
            break;
          }
        }
        if (!feasible) continue;

        // O(N * K) linear frontier matcher (K <= 5): for each step s, track the latest
        // (maximum) startMs that completes steps 0..s strictly before the current event.
        // Updating steps in reverse order prevents a single event from satisfying two steps.
        const stepMatches: StepMatchRecord[][] = Array.from({ length: numSteps }, () => []);
        const bestCompleted: (StepCompletion | null)[] = new Array<StepCompletion | null>(
          numSteps
        ).fill(null);
        let finalCompletion: StepCompletion | null = null;

        for (let i = 0; i < bucket.entries.length && !finalCompletion; i += 1) {
          const item = bucket.entries[i]!;
          for (let s = numSteps - 1; s >= 0; s -= 1) {
            if ((item.stepMask & (1 << s)) === 0) continue;
            const prevBest = s === 0 ? null : (bestCompleted[s - 1] ?? null);
            const matchesForStep = stepMatches[s]!;
            matchesForStep.push({ entry: item, prevBest });

            const minCount = steps[s]!.minCount;
            if (matchesForStep.length < minCount) continue;

            const firstOfBlock = matchesForStep[matchesForStep.length - minCount]!;
            if (s === 0) {
              bestCompleted[0] = {
                startMs: firstOfBlock.entry.ms,
                step: 0,
                endMatchPos: matchesForStep.length - 1,
                prev: null,
              };
            } else if (firstOfBlock.prevBest !== null) {
              const completion: StepCompletion = {
                startMs: firstOfBlock.prevBest.startMs,
                step: s,
                endMatchPos: matchesForStep.length - 1,
                prev: firstOfBlock.prevBest,
              };
              bestCompleted[s] = completion;
              if (s === numSteps - 1 && item.ms - completion.startMs <= windowMs) {
                finalCompletion = completion;
                break;
              }
            }
          }
        }

        let matchedEvents: { event: NormalizedSiemEvent; ms: number }[] | null = null;
        if (finalCompletion) {
          const stageSlices: { event: NormalizedSiemEvent; ms: number }[][] = [];
          let cur: StepCompletion | null = finalCompletion;
          while (cur !== null) {
            const minCount = steps[cur.step]!.minCount;
            const matchesForStep = stepMatches[cur.step]!;
            const startPos = cur.endMatchPos - minCount + 1;
            const slice: { event: NormalizedSiemEvent; ms: number }[] = [];
            for (let p = startPos; p <= cur.endMatchPos; p += 1) {
              const rec = matchesForStep[p];
              if (rec) slice.push(rec.entry);
            }
            stageSlices.push(slice);
            cur = cur.prev;
          }
          stageSlices.reverse();
          matchedEvents = stageSlices.flat();
        }

        if (matchedEvents && matchedEvents.length > 0) {
          const first = matchedEvents[0]?.event;
          const last = matchedEvents[matchedEvents.length - 1]?.event;
          if (!first || !last) continue;
          const fp = sha256LengthPrefixed([
            'siem_seq',
            rule.rule_key,
            gKey,
            first.observed_at.slice(0, 13),
          ]);
          matches.push({
            fingerprint: fp,
            rule_key: rule.rule_key,
            title: rule.title,
            severity: rule.severity,
            mitre_techniques: rule.mitre_techniques,
            group_key: gKey,
            event_count: matchedEvents.length,
            first_seen_at: first.observed_at,
            last_seen_at: last.observed_at,
            matched_digests: matchedEvents.slice(0, 25).map((e) => e.event.raw_digest),
            summary: `${rule.title}: ${compiled.matchSteps.length}-stage sequence matched for ${gKey} across ${matchedEvents.length} events within ${def.window_seconds}s.`,
            evidence: {
              group_key: gKey,
              stages_matched: compiled.matchSteps.length,
              window_seconds: def.window_seconds,
              source_types: [...new Set(matchedEvents.map((e) => e.event.source_type))],
            },
          });
        }
      }
    }
  }

  return matches.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.last_seen_at.localeCompare(a.last_seen_at);
  });
}

// ---------------------------------------------------------------------------
// 5. 14 Built-in High-Volume SIEM Correlation Rules
// ---------------------------------------------------------------------------

export const BUILTIN_SIEM_RULES: readonly SiemCorrelationRule[] = [
  {
    rule_key: 'siem:waf_probe_to_origin_5xx',
    title: 'WAF SQLi/XSS/RCE probe wave followed by origin 5xx spike',
    description:
      'Correlates edge WAF attack probes with subsequent origin HTTP 5xx server error spikes on the same host.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1190'],
    definition: {
      mode: 'sequence',
      group_by: ['host'],
      window_seconds: 300,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'tags', in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal', 'attack'] },
          ],
          min_count: 3,
        },
        {
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'http_status', gte: 500 },
          ],
          min_count: 3,
        },
      ],
    },
  },
  {
    rule_key: 'siem:cloudtrail_iam_escalation_and_trail_stop',
    title: 'Cloud IAM privilege escalation followed by audit trail tampering',
    description:
      'Correlates cloud IAM policy/key escalation with CloudTrail StopLogging, DeleteTrail, or UpdateTrail by the same actor.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1098', 'T1562.008'],
    definition: {
      mode: 'sequence',
      group_by: ['actor'],
      window_seconds: 1800,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'cloud_audit' },
            {
              field: 'action',
              in: [
                'AttachUserPolicy',
                'AttachRolePolicy',
                'PutUserPolicy',
                'PutRolePolicy',
                'CreateAccessKey',
                'SetIamPolicy',
              ],
            },
          ],
          min_count: 1,
        },
        {
          where: [
            { field: 'source_type', equals: 'cloud_audit' },
            { field: 'action', in: ['StopLogging', 'DeleteTrail', 'UpdateTrail'] },
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:cloudtrail_root_console_login',
    title: 'Cloud root account activity or ConsoleLogin observed',
    description:
      'Detects AWS root account authentication or API operations in CloudTrail audit logs.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1078.004'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'root_account' },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_cluster_admin_binding',
    title: 'Kubernetes cluster-admin ClusterRoleBinding created or modified',
    description:
      'Detects creation or modification of a cluster-admin binding in Kubernetes audit logs.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1098', 'T1609'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_cluster_admin_binding' },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_exec_into_prod_pod',
    title: 'Interactive exec or attach into production Kubernetes pod',
    description:
      'Detects pods/exec or pods/attach operations targeting production or kube-system namespaces.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1609'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_pod_exec' },
        { field: 'attrs.k8s_namespace', in: ['prod', 'production', 'kube-system'] },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_bulk_secret_enumeration',
    title: 'Bulk Kubernetes secret enumeration by single principal',
    description:
      'Detects a principal reading 5 or more distinct Kubernetes secrets within 5 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.007'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_secret_read' },
      ],
      group_by: ['actor'],
      window_seconds: 300,
      threshold: 5,
      distinct_field: 'target',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:distributed_waf_idp_brute_force',
    title: 'Distributed brute force across multiple source IPs',
    description:
      'Detects denied or failed authentication requests targeting the same host from 5 or more distinct source IPs within 10 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.004'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'outcome', in: ['denied', 'failure', 'blocked'] },
        { field: 'tags', in: ['auth_endpoint', 'auth', 'auth_failure'] },
      ],
      group_by: ['host'],
      window_seconds: 600,
      threshold: 10,
      distinct_field: 'src_ip',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:single_ip_credential_spray',
    title: 'Single-IP password spraying across multiple accounts',
    description:
      'Detects one source IP producing failed/denied authentication across 5 or more distinct actors.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.003'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'outcome', in: ['denied', 'failure'] },
        { field: 'tags', in: ['auth', 'auth_failure', 'auth_endpoint'] },
      ],
      group_by: ['src_ip'],
      window_seconds: 600,
      threshold: 5,
      distinct_field: 'actor',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:mass_storage_object_exfiltration',
    title: 'Mass cloud storage object read burst (possible exfiltration)',
    description:
      'Detects 25 or more storage object reads (GetObject/storage.objects.get) by one actor in 10 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1530'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'storage_read' },
      ],
      group_by: ['actor'],
      window_seconds: 600,
      threshold: 25,
    },
  },
  {
    rule_key: 'siem:waf_sensitive_file_probe_wave',
    title: 'Sensitive configuration and admin path probing wave',
    description:
      'Detects repeated requests probing /.env, /.git, /actuator, or /etc/passwd from a single source IP.',
    severity: 'medium',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1595.003'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'waf_http' },
        { field: 'tags', equals: 'sensitive_probe' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 5,
    },
  },
  {
    rule_key: 'siem:ssh_or_syslog_auth_burst',
    title: 'Syslog or SSH authentication failure burst',
    description:
      'Detects 10 or more syslog authentication failures from a single source IP within 5 minutes.',
    severity: 'medium',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.001'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'syslog' },
        { field: 'tags', equals: 'auth_failure' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 10,
    },
  },
  {
    rule_key: 'siem:egress_or_dns_ioc_hit',
    title: 'High-confidence DNS or network egress IOC match',
    description:
      'Detects high or critical severity DNS or outbound network events tagged with threat intelligence hits.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1071'],
    definition: {
      mode: 'single',
      where: [
        { field: 'tags', in: ['ioc_hit', 'threat_intel', 'dns_c2', 'egress_blocked'] },
        { field: 'severity', in: ['high', 'critical'] },
      ],
    },
  },
  {
    rule_key: 'siem:waf_sqli_rce_block_spike',
    title: 'High-volume WAF SQLi, XSS, SSRF, or RCE exploit attempts from one IP',
    description:
      'Detects 10 or more WAF-observed exploit attempts from a single IP within 5 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1190'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'waf_http' },
        { field: 'tags', in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal'] },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 10,
    },
  },
  {
    rule_key: 'siem:cloud_public_bucket_exposure',
    title: 'Cloud storage bucket or policy exposed publicly',
    description:
      'Detects cloud audit events removing public access blocks or granting public bucket policies/ACLs.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1537'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'public_exposure' },
      ],
    },
  },
];

// ---------------------------------------------------------------------------
// 6. Fast Deterministic IOC Matcher (O(1) Hash + Prefix-Grouped CIDR Bitmask)
// ---------------------------------------------------------------------------

export interface SiemIocEntry {
  readonly id?: string | undefined;
  readonly ioc_type: SiemIocType;
  readonly ioc_value: string;
  readonly severity: Severity;
  readonly confidence: number;
  readonly source: string;
  readonly description?: string | null | undefined;
  readonly tags?: readonly string[] | undefined;
  readonly active?: boolean | undefined;
  readonly expires_at?: string | Date | null | undefined;
}

export interface CompiledIocIndex {
  readonly ipMap: Map<string, SiemIocEntry[]>;
  readonly cidrV4ByPrefix: Map<number, Map<number, SiemIocEntry[]>>;
  readonly cidrV6ByPrefix: Map<number, Map<bigint, SiemIocEntry[]>>;
  readonly domainMap: Map<string, SiemIocEntry[]>;
  readonly sha256Map: Map<string, SiemIocEntry[]>;
  readonly userAgentMap: Map<string, SiemIocEntry[]>;
  readonly ja3Map: Map<string, SiemIocEntry[]>;
  readonly activeCount: number;
}

const IPV6_ALL_ONES = (1n << 128n) - 1n;

function pushMultiMap<K, V>(map: Map<K, V[]>, key: K, val: V): void {
  let list = map.get(key);
  if (!list) {
    list = [];
    map.set(key, list);
  }
  list.push(val);
}

function normalizeDomain(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.endsWith('.')) s = s.slice(0, -1);
  if (s.length < 3 || s.length > 253 || !s.includes('.')) return null;
  if (!/^[a-z0-9.-]+$/.test(s)) return null;
  return s;
}

/** Compiles structured IOC records into O(1) exact hash maps and prefix-indexed IPv4/IPv6 CIDR tables. */
export function compileIocIndex(
  iocs: readonly SiemIocEntry[],
  now: Date = new Date()
): CompiledIocIndex {
  const ipMap = new Map<string, SiemIocEntry[]>();
  const cidrV4ByPrefix = new Map<number, Map<number, SiemIocEntry[]>>();
  const cidrV6ByPrefix = new Map<number, Map<bigint, SiemIocEntry[]>>();
  const domainMap = new Map<string, SiemIocEntry[]>();
  const sha256Map = new Map<string, SiemIocEntry[]>();
  const userAgentMap = new Map<string, SiemIocEntry[]>();
  const ja3Map = new Map<string, SiemIocEntry[]>();
  const nowMs = now.getTime();
  let activeCount = 0;

  for (const ioc of iocs) {
    if (ioc.active === false) continue;
    if (ioc.expires_at !== undefined && ioc.expires_at !== null) {
      const expMs =
        ioc.expires_at instanceof Date ? ioc.expires_at.getTime() : Date.parse(ioc.expires_at);
      if (!Number.isNaN(expMs) && expMs <= nowMs) continue;
    }

    switch (ioc.ioc_type) {
      case 'ip': {
        const norm = normalizeIpAddress(ioc.ioc_value);
        if (norm) {
          pushMultiMap(ipMap, norm, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'cidr': {
        const parsed = parseCidr(ioc.ioc_value);
        if (parsed?.version === 4 && parsed.networkV4 !== undefined) {
          let netMap = cidrV4ByPrefix.get(parsed.prefix);
          if (!netMap) {
            netMap = new Map<number, SiemIocEntry[]>();
            cidrV4ByPrefix.set(parsed.prefix, netMap);
          }
          pushMultiMap(netMap, parsed.networkV4, ioc);
          activeCount += 1;
        } else if (parsed?.version === 6 && parsed.networkV6 !== undefined) {
          let netMap = cidrV6ByPrefix.get(parsed.prefix);
          if (!netMap) {
            netMap = new Map<bigint, SiemIocEntry[]>();
            cidrV6ByPrefix.set(parsed.prefix, netMap);
          }
          pushMultiMap(netMap, parsed.networkV6, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'domain': {
        const norm = normalizeDomain(ioc.ioc_value);
        if (norm) {
          pushMultiMap(domainMap, norm, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'sha256': {
        const clean = ioc.ioc_value
          .trim()
          .toLowerCase()
          .replace(/^sha256:/, '');
        if (SHA256_HEX_PATTERN.test(clean)) {
          pushMultiMap(sha256Map, clean, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'user_agent': {
        const clean = stripControlChars(ioc.ioc_value, 512).toLowerCase();
        if (clean.length > 0) {
          pushMultiMap(userAgentMap, clean, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'ja3': {
        const clean = ioc.ioc_value.trim().toLowerCase().replace(/^ja3:/, '');
        if (JA3_HEX_PATTERN.test(clean)) {
          pushMultiMap(ja3Map, clean, ioc);
          activeCount += 1;
        }
        break;
      }
    }
  }

  return {
    ipMap,
    cidrV4ByPrefix,
    cidrV6ByPrefix,
    domainMap,
    sha256Map,
    userAgentMap,
    ja3Map,
    activeCount,
  };
}

export interface SiemIocMatch {
  readonly event_kind: 'siem' | 'edr';
  readonly event_digest: string;
  readonly observed_at: string;
  readonly matched_field: string;
  readonly matched_value: string;
  readonly ioc: SiemIocEntry;
}

function lookupIpInIndex(index: CompiledIocIndex, rawIp: string): SiemIocEntry[] {
  const norm = normalizeIpAddress(rawIp);
  if (!norm) return [];
  const hits: SiemIocEntry[] = [];
  const exact = index.ipMap.get(norm);
  if (exact) hits.push(...exact);

  const v4 = parseIpv4ToUint32(norm);
  if (v4 !== null) {
    for (const [prefix, netMap] of index.cidrV4ByPrefix) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const net = (v4 & mask) >>> 0;
      const found = netMap.get(net);
      if (found) hits.push(...found);
    }
  } else {
    const v6 = parseIpv6ToBigInt(norm);
    if (v6 !== null) {
      for (const [prefix, netMap] of index.cidrV6ByPrefix) {
        const mask = prefix === 0 ? 0n : IPV6_ALL_ONES ^ ((1n << BigInt(128 - prefix)) - 1n);
        const net = v6 & mask;
        const found = netMap.get(net);
        if (found) hits.push(...found);
      }
    }
  }
  return hits;
}

function lookupDomainInIndex(index: CompiledIocIndex, rawDomain: string): SiemIocEntry[] {
  const norm = normalizeDomain(rawDomain);
  if (!norm) return [];
  const hits: SiemIocEntry[] = [];
  const labels = norm.split('.');
  const maxDepth = Math.min(labels.length - 1, 16);
  for (let start = 0; start < maxDepth; start += 1) {
    const candidate = labels.slice(start).join('.');
    const found = index.domainMap.get(candidate);
    if (found) hits.push(...found);
  }
  return hits;
}

/**
 * Matches normalized SIEM events and/or eBPF EDR events against IOC records
 * with O(1) hash lookups and prefix-grouped IPv4/IPv6 CIDR bitmask checks.
 */
export function matchSiemIocs(
  events: readonly (NormalizedSiemEvent | EdrEventInput)[],
  iocsOrIndex: readonly SiemIocEntry[] | CompiledIocIndex,
  now: Date = new Date()
): SiemIocMatch[] {
  const index = Array.isArray(iocsOrIndex)
    ? compileIocIndex(iocsOrIndex, now)
    : (iocsOrIndex as CompiledIocIndex);
  if (index.activeCount === 0 || events.length === 0) return [];

  const matches: SiemIocMatch[] = [];
  const seen = new Set<string>();

  const recordHit = (
    eventKind: 'siem' | 'edr',
    digest: string,
    observedAt: string,
    field: string,
    value: string,
    ioc: SiemIocEntry
  ) => {
    const key = `${digest}:${ioc.ioc_type}:${ioc.ioc_value}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({
      event_kind: eventKind,
      event_digest: digest,
      observed_at: observedAt,
      matched_field: field,
      matched_value: value,
      ioc,
    });
  };

  for (const event of events) {
    const isEdr = 'producer' in event;
    const eventKind: 'siem' | 'edr' = isEdr ? 'edr' : 'siem';

    const ipChecks: [string, string | undefined][] = isEdr
      ? [['dest_ip', event.dest_ip]]
      : [
          ['src_ip', event.src_ip],
          ['dest_ip', event.dest_ip],
        ];
    for (const [field, ip] of ipChecks) {
      if (!ip) continue;
      for (const ioc of lookupIpInIndex(index, ip)) {
        recordHit(eventKind, event.raw_digest, event.observed_at, field, ip, ioc);
      }
    }

    // Domain lookups
    const domainCandidates: [string, string | undefined][] = [];
    if (event.host) domainCandidates.push(['host', event.host]);
    if (!isEdr && event.target) domainCandidates.push(['target', event.target]);
    if (isRecord(event.attrs)) {
      if (typeof event.attrs.domain === 'string')
        domainCandidates.push(['attrs.domain', event.attrs.domain]);
      if (typeof event.attrs.dest_domain === 'string') {
        domainCandidates.push(['attrs.dest_domain', event.attrs.dest_domain]);
      }
    }
    for (const [field, dom] of domainCandidates) {
      if (!dom) continue;
      for (const ioc of lookupDomainInIndex(index, dom)) {
        recordHit(eventKind, event.raw_digest, event.observed_at, field, dom, ioc);
      }
    }

    // SHA-256 lookups
    const shaCandidates: [string, string | undefined][] = [];
    if (isEdr) {
      shaCandidates.push(['sha256', event.sha256]);
      if (event.image_digest) {
        const idx = event.image_digest.toLowerCase().indexOf('sha256:');
        if (idx >= 0)
          shaCandidates.push(['image_digest', event.image_digest.slice(idx + 7, idx + 71)]);
      }
    } else if (isRecord(event.attrs)) {
      if (typeof event.attrs.sha256 === 'string')
        shaCandidates.push(['attrs.sha256', event.attrs.sha256]);
      if (typeof event.attrs.file_hash === 'string') {
        shaCandidates.push(['attrs.file_hash', event.attrs.file_hash]);
      }
    }
    for (const [field, hash] of shaCandidates) {
      if (!hash) continue;
      const clean = hash
        .trim()
        .toLowerCase()
        .replace(/^sha256:/, '');
      const hits = index.sha256Map.get(clean);
      if (hits) {
        for (const ioc of hits) {
          recordHit(eventKind, event.raw_digest, event.observed_at, field, clean, ioc);
        }
      }
    }

    // User-Agent & JA3 & SIEM indicators
    if (!isEdr) {
      if (event.user_agent) {
        const uaLower = event.user_agent.trim().toLowerCase();
        const firstToken = uaLower.split(/\s+/)[0] ?? '';
        const uaHits = [
          ...(index.userAgentMap.get(uaLower) ?? []),
          ...(firstToken && firstToken !== uaLower
            ? (index.userAgentMap.get(firstToken) ?? [])
            : []),
        ];
        for (const ioc of uaHits) {
          recordHit(
            eventKind,
            event.raw_digest,
            event.observed_at,
            'user_agent',
            event.user_agent,
            ioc
          );
        }
      }

      if (isRecord(event.attrs) && typeof event.attrs.ja3 === 'string') {
        const cleanJa3 = event.attrs.ja3.trim().toLowerCase();
        const hits = index.ja3Map.get(cleanJa3);
        if (hits) {
          for (const ioc of hits) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'attrs.ja3', cleanJa3, ioc);
          }
        }
      }

      for (const ind of event.indicators) {
        const lowerInd = ind.trim().toLowerCase();
        if (lowerInd.startsWith('ja3:')) {
          const clean = lowerInd.slice(4);
          for (const ioc of index.ja3Map.get(clean) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (SHA256_HEX_PATTERN.test(lowerInd)) {
          for (const ioc of index.sha256Map.get(lowerInd) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (JA3_HEX_PATTERN.test(lowerInd)) {
          for (const ioc of index.ja3Map.get(lowerInd) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (normalizeIpAddress(lowerInd) !== null) {
          for (const ioc of lookupIpInIndex(index, lowerInd)) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else {
          for (const ioc of lookupDomainInIndex(index, lowerInd)) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        }
      }
    }
  }

  return matches.sort((a, b) => SEVERITY_RANK[b.ioc.severity] - SEVERITY_RANK[a.ioc.severity]);
}

// ---------------------------------------------------------------------------
// 7. WAF Mitigation Live-Effectiveness Analyzer
// ---------------------------------------------------------------------------

export const WAF_PROMOTION_READINESS = [
  'ready_for_enforcing',
  'needs_tuning',
  'insufficient_traffic',
  'ready_for_retirement_after_fix',
] as const;
export type WafPromotionReadiness = (typeof WAF_PROMOTION_READINESS)[number];

export interface WafMitigationTelemetryInput {
  readonly id?: string | undefined;
  readonly rule_name: string;
  readonly rule_id?: string | undefined;
  readonly target_scope: string;
  readonly rule_mode: 'draft' | 'audit_only' | 'enforcing' | 'retired' | 'expired';
  readonly deployed_at: Date | string;
  readonly expires_at?: Date | string | undefined;
  readonly finding_status?: string | undefined;
  readonly followup_status?: string | undefined;
}

export interface WafMitigationTelemetryReport {
  readonly classification: 'temporary_mitigation';
  readonly is_remediation: false;
  readonly remediation_required: true;
  readonly rule_name: string;
  readonly rule_mode: WafMitigationTelemetryInput['rule_mode'];
  readonly observation_hours: number;
  readonly total_scope_requests: number;
  readonly rule_matched_hits: number;
  readonly attack_hits: number;
  readonly blocked_hits: number;
  readonly audit_hits: number;
  readonly estimated_false_positives: number;
  readonly estimated_false_positive_rate: number;
  readonly distinct_attack_ips: number;
  readonly top_attack_ips: readonly { readonly ip: string; readonly hits: number }[];
  readonly promotion_readiness: WafPromotionReadiness;
  readonly reasons: readonly string[];
  readonly next_steps: readonly string[];
  readonly disclaimer: string;
}

const ATTACK_TAG_SET = new Set([
  'sqli',
  'xss',
  'ssrf',
  'rce',
  'path_traversal',
  'sensitive_probe',
  'probe',
  'scanner',
  'attack',
  'ioc_hit',
]);

function extractScopePathPrefix(scope: string): string | null {
  const trimmed = scope.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx < 0) return null;
  const sub = trimmed.slice(slashIdx);
  const end = sub.search(/[\s,*?]/);
  const prefix = (end > 0 ? sub.slice(0, end) : sub).toLowerCase();
  return prefix.length > 0 ? prefix : null;
}

/**
 * Evaluates live `waf_http` SIEM telemetry against an active temporary WAF mitigation
 * to quantify attack hits, estimate benign false-positive collisions, and determine
 * promotion or post-fix retirement readiness.
 */
export function analyzeWafMitigationTelemetry(
  mitigation: WafMitigationTelemetryInput,
  events: readonly NormalizedSiemEvent[],
  options?: {
    now?: Date;
    min_audit_hours?: number;
    min_observed_requests?: number;
    max_fp_rate?: number;
  }
): WafMitigationTelemetryReport {
  const now = options?.now ?? new Date();
  const minAuditHours = options?.min_audit_hours ?? 24;
  const minObservedRequests = options?.min_observed_requests ?? 20;
  const maxFpRate = options?.max_fp_rate ?? 0.02;

  const deployedMs =
    mitigation.deployed_at instanceof Date
      ? mitigation.deployed_at.getTime()
      : Date.parse(mitigation.deployed_at);
  const observationHours = Number.isNaN(deployedMs)
    ? 0
    : Math.max(0, Math.round(((now.getTime() - deployedMs) / 3_600_000) * 100) / 100);

  const scopePrefix = extractScopePathPrefix(mitigation.target_scope);
  const ruleIds = new Set(
    [mitigation.rule_id, mitigation.rule_name]
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      .map((v) => v.trim().toLowerCase())
  );

  let totalScopeRequests = 0;
  let ruleMatchedHits = 0;
  let attackHits = 0;
  let blockedHits = 0;
  let auditHits = 0;
  let estimatedFalsePositives = 0;
  const attackIpCounts = new Map<string, number>();

  for (const ev of events) {
    if (ev.source_type !== 'waf_http') continue;
    const evMs = Date.parse(ev.observed_at);
    if (!Number.isNaN(deployedMs) && !Number.isNaN(evMs) && evMs < deployedMs) continue;

    const evRuleLower = ev.waf_rule_id?.trim().toLowerCase();
    const ruleMatched = evRuleLower !== undefined && ruleIds.has(evRuleLower);
    const pathMatched =
      scopePrefix !== null &&
      ev.http_path !== undefined &&
      ev.http_path.toLowerCase().startsWith(scopePrefix);

    if (!ruleMatched && !pathMatched) continue;
    totalScopeRequests += 1;

    if (!ruleMatched) continue;
    ruleMatchedHits += 1;

    if (
      ev.waf_action === 'block' ||
      ev.waf_action === 'challenge' ||
      ev.waf_action === 'rate_limit'
    ) {
      blockedHits += 1;
    } else if (ev.waf_action === 'log' || ev.waf_action === 'count') {
      auditHits += 1;
    }

    const explicitBenign =
      ev.tags.includes('benign') ||
      ev.tags.includes('false_positive') ||
      ev.tags.includes('healthcheck');
    const hasAttackSignal =
      !explicitBenign &&
      (ev.tags.some((t) => ATTACK_TAG_SET.has(t)) ||
        classifyHttpAttackTags(ev.http_path, ev.user_agent).some((t) => ATTACK_TAG_SET.has(t)) ||
        ev.severity === 'high' ||
        ev.severity === 'critical');

    if (hasAttackSignal) {
      attackHits += 1;
      if (ev.src_ip) {
        attackIpCounts.set(ev.src_ip, (attackIpCounts.get(ev.src_ip) ?? 0) + 1);
      }
    } else {
      const looksBenignCollision =
        explicitBenign ||
        (ev.http_status !== undefined && ev.http_status >= 200 && ev.http_status < 400) ||
        ev.actor !== undefined;
      if (looksBenignCollision) {
        estimatedFalsePositives += 1;
      } else {
        attackHits += 1;
        if (ev.src_ip) {
          attackIpCounts.set(ev.src_ip, (attackIpCounts.get(ev.src_ip) ?? 0) + 1);
        }
      }
    }
  }

  const fpDenominator = Math.max(totalScopeRequests, ruleMatchedHits, 1);
  const estimatedFpRate = Math.round((estimatedFalsePositives / fpDenominator) * 10_000) / 10_000;
  const hitFpRatio = ruleMatchedHits > 0 ? estimatedFalsePositives / ruleMatchedHits : 0;

  const topAttackIps = [...attackIpCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 10)
    .map(([ip, hits]) => ({ ip, hits }));

  const findingFixed =
    mitigation.finding_status === 'fixed' ||
    mitigation.finding_status === 'retired' ||
    mitigation.followup_status === 'verified_fixed';

  const reasons: string[] = [];
  const nextSteps: string[] = [];
  let readiness: WafPromotionReadiness;

  if (findingFixed) {
    readiness = 'ready_for_retirement_after_fix';
    reasons.push('Underlying finding or remediation follow-up is verified fixed.');
    nextSteps.push(
      'Retire this temporary WAF rule cleanly after confirming post-fix traffic stability and record retirement_reason.'
    );
  } else if (estimatedFpRate > maxFpRate || (estimatedFalsePositives >= 3 && hitFpRatio >= 0.25)) {
    readiness = 'needs_tuning';
    reasons.push(
      `Observed ${estimatedFalsePositives} estimated benign collisions (${(estimatedFpRate * 100).toFixed(2)}% of scoped traffic), exceeding the ${(maxFpRate * 100).toFixed(1)}% false-positive ceiling.`
    );
    nextSteps.push(
      'Keep rule in audit_only mode and tighten path, header, or parameter predicates before enforcing.'
    );
    nextSteps.push('Continue root-cause code/config remediation follow-up in parallel.');
  } else if (observationHours < minAuditHours || totalScopeRequests < minObservedRequests) {
    readiness = 'insufficient_traffic';
    if (observationHours < minAuditHours) {
      reasons.push(
        `Rule has been observed for ${observationHours}h, below the ${minAuditHours}h minimum audit window.`
      );
    }
    if (totalScopeRequests < minObservedRequests) {
      reasons.push(
        `Observed ${totalScopeRequests} scoped requests, below the ${minObservedRequests}-request baseline required to validate false-positive risk.`
      );
    }
    nextSteps.push(
      'Keep rule in audit_only mode until the observation window and traffic floor are met.'
    );
    nextSteps.push('Track root-cause remediation follow-up to closure.');
  } else {
    readiness = 'ready_for_enforcing';
    reasons.push(
      `Observed ${totalScopeRequests} scoped requests over ${observationHours}h with ${attackHits} attack hits and ${estimatedFalsePositives} estimated false positives (${(estimatedFpRate * 100).toFixed(2)}%).`
    );
    nextSteps.push(
      mitigation.rule_mode === 'enforcing'
        ? 'Rule is actively enforcing with low false-positive risk; keep tracking root-cause remediation and retire before TTL expiry.'
        : 'Promote temporary WAF mitigation from audit_only to enforcing while keeping its bounded TTL and remediation follow-up active.'
    );
  }

  return {
    classification: 'temporary_mitigation',
    is_remediation: false,
    remediation_required: true,
    rule_name: mitigation.rule_name,
    rule_mode: mitigation.rule_mode,
    observation_hours: observationHours,
    total_scope_requests: totalScopeRequests,
    rule_matched_hits: ruleMatchedHits,
    attack_hits: attackHits,
    blocked_hits: blockedHits,
    audit_hits: auditHits,
    estimated_false_positives: estimatedFalsePositives,
    estimated_false_positive_rate: estimatedFpRate,
    distinct_attack_ips: attackIpCounts.size,
    top_attack_ips: topAttackIps,
    promotion_readiness: readiness,
    reasons,
    next_steps: nextSteps,
    disclaimer: EDR_WAF_DISCLAIMER,
  };
}

// ---------------------------------------------------------------------------
// 8. Cross-Layer Attack-Story Correlator (SIEM + eBPF EDR + Behavioral ML + Findings)
// ---------------------------------------------------------------------------

export interface BehavioralInsightSignal {
  readonly id?: string | undefined;
  readonly subject_kind: string;
  readonly subject_id: string;
  readonly pattern_class: string;
  readonly anomaly_score: number;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly observed_at: string;
  readonly mitre_techniques?: readonly string[] | undefined;
  readonly host?: string | undefined;
  readonly src_ip?: string | undefined;
  readonly container_id?: string | undefined;
  readonly route?: string | undefined;
}

export type AttackStoryLayer =
  'waf_siem' | 'cloud_k8s_siem' | 'ebpf_edr' | 'behavioral_ml' | 'static_finding';

export interface AttackStoryTimelineEntry {
  readonly timestamp: string;
  readonly layer: AttackStoryLayer;
  readonly mitre_tactic: string;
  readonly mitre_techniques: readonly string[];
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly ref_id: string;
}

export interface CrossLayerAttackStory {
  readonly story_key: string;
  readonly severity: Severity;
  readonly layers_involved: readonly AttackStoryLayer[];
  readonly shared_pivots: readonly string[];
  readonly kill_chain_stages: readonly string[];
  readonly mitre_techniques: readonly string[];
  readonly first_seen_at: string;
  readonly last_seen_at: string;
  readonly timeline: readonly AttackStoryTimelineEntry[];
  readonly executive_summary: string;
  readonly immediate_temporary_mitigation: {
    readonly classification: 'temporary_mitigation';
    readonly is_remediation: false;
    readonly summary: string;
    readonly actions: readonly string[];
    readonly disclaimer: string;
  };
  readonly root_cause_remediation: {
    readonly summary: string;
    readonly actions: readonly string[];
  };
}

const KILL_CHAIN_ORDER: readonly string[] = [
  'reconnaissance',
  'initial_access',
  'execution',
  'persistence',
  'privilege_escalation',
  'defense_evasion',
  'credential_access',
  'discovery',
  'lateral_movement',
  'collection',
  'command_and_control',
  'exfiltration',
  'impact',
];

function inferMitreTactic(techniques: readonly string[], layer: AttackStoryLayer): string {
  for (const raw of techniques) {
    const t = raw.split('.')[0] ?? raw;
    if (t === 'T1595') return 'reconnaissance';
    if (t === 'T1190' || t === 'T1078') return 'initial_access';
    if (t === 'T1059' || t === 'T1609' || t === 'T1204') return 'execution';
    if (t === 'T1053' || t === 'T1543' || t === 'T1547' || t === 'T1098' || t === 'T1574')
      return 'persistence';
    if (t === 'T1611' || t === 'T1548' || t === 'T1068') return 'privilege_escalation';
    if (t === 'T1070' || t === 'T1562' || t === 'T1620' || t === 'T1055' || t === 'T1014') {
      return 'defense_evasion';
    }
    if (t === 'T1552' || t === 'T1003' || t === 'T1110') return 'credential_access';
    if (t === 'T1071') return 'command_and_control';
    if (t === 'T1530' || t === 'T1537') return 'exfiltration';
    if (t === 'T1496') return 'impact';
  }
  switch (layer) {
    case 'waf_siem':
      return 'initial_access';
    case 'ebpf_edr':
      return 'execution';
    case 'behavioral_ml':
      return 'discovery';
    case 'cloud_k8s_siem':
      return 'privilege_escalation';
    case 'static_finding':
      return 'initial_access';
  }
}

interface StoryNode {
  readonly id: number;
  readonly layer: AttackStoryLayer;
  readonly timestamp: string;
  readonly ms: number;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly ref_id: string;
  readonly mitre: readonly string[];
  readonly pivots: readonly string[];
  readonly isStaticFinding?: boolean;
}

class UnionFind {
  private readonly parent: number[];
  constructor(size: number) {
    this.parent = Array.from({ length: size }, (_, i) => i);
  }
  find(x: number): number {
    let cur = x;
    while (this.parent[cur] !== cur) {
      const p = this.parent[cur] ?? cur;
      this.parent[cur] = this.parent[p] ?? p;
      cur = p;
    }
    return cur;
  }
  union(a: number, b: number): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) this.parent[rb] = ra;
  }
}

function normRoute(path: string | undefined): string | null {
  if (!path) return null;
  const q = path.indexOf('?');
  const base = (q >= 0 ? path.slice(0, q) : path).trim().toLowerCase();
  return base.startsWith('/') && base.length > 1 ? base : null;
}

/**
 * Unifies SIEM events, eBPF EDR detections, Behavioral ML insights, and open static findings
 * sharing (host | container | actor | src_ip | route | image_digest) within a time window into
 * deterministic MITRE ATT&CK kill-chain attack stories.
 */
export function correlateCrossLayerAttackStory(input: {
  readonly siem_events?: readonly NormalizedSiemEvent[] | undefined;
  readonly edr_detections?: readonly EdrDetection[] | undefined;
  readonly behavioral_insights?: readonly BehavioralInsightSignal[] | undefined;
  readonly open_findings?: readonly RuntimeCorrelatableFinding[] | undefined;
  readonly window_seconds?: number | undefined;
}): CrossLayerAttackStory[] {
  const windowMs = (input.window_seconds ?? 3600) * 1000;
  const nodes: StoryNode[] = [];
  let nextId = 0;

  for (const ev of input.siem_events ?? []) {
    const relevant =
      ev.severity !== 'info' ||
      ev.outcome === 'blocked' ||
      ev.outcome === 'denied' ||
      ev.tags.some((t) => ATTACK_TAG_SET.has(t));
    if (!relevant) continue;
    const ms = Date.parse(ev.observed_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [];
    if (ev.host) pivots.push(`host:${ev.host.toLowerCase()}`);
    if (ev.actor) pivots.push(`actor:${ev.actor.toLowerCase()}`);
    if (ev.src_ip) pivots.push(`src_ip:${ev.src_ip}`);
    const route = normRoute(ev.http_path);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;

    nodes.push({
      id: nextId++,
      layer: ev.source_type === 'waf_http' ? 'waf_siem' : 'cloud_k8s_siem',
      timestamp: ev.observed_at,
      ms,
      severity: ev.severity,
      title: `${ev.source_type}: ${ev.action}`,
      summary: ev.message ?? `${ev.source_type} ${ev.action} (${ev.outcome})`,
      ref_id: ev.raw_digest,
      mitre: ev.mitre_techniques,
      pivots,
    });
  }

  for (const det of input.edr_detections ?? []) {
    const ms = Date.parse(det.first_seen_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [`host:${det.host.toLowerCase()}`];
    if (det.container_id) pivots.push(`container:${det.container_id.toLowerCase()}`);
    if (det.image_digest) pivots.push(`image_digest:${det.image_digest.toLowerCase()}`);
    const route = normRoute(det.waf_mitigation_hint?.route_hint);
    if (route) pivots.push(`route:${route}`);
    if (det.runtime_evidence.dest_ip) pivots.push(`src_ip:${det.runtime_evidence.dest_ip}`);

    nodes.push({
      id: nextId++,
      layer: 'ebpf_edr',
      timestamp: det.first_seen_at,
      ms,
      severity: det.severity,
      title: det.title,
      summary: det.summary,
      ref_id: det.fingerprint,
      mitre: det.mitre_techniques,
      pivots,
    });
  }

  for (const ins of input.behavioral_insights ?? []) {
    const ms = Date.parse(ins.observed_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [];
    if (ins.host) pivots.push(`host:${ins.host.toLowerCase()}`);
    if (ins.container_id) pivots.push(`container:${ins.container_id.toLowerCase()}`);
    if (ins.src_ip) pivots.push(`src_ip:${ins.src_ip}`);
    if (ins.subject_kind === 'user' || ins.subject_kind === 'api_key') {
      pivots.push(`actor:${ins.subject_id.toLowerCase()}`);
    } else if (ins.subject_kind === 'network') {
      const ip = normalizeIpAddress(ins.subject_id);
      if (ip) pivots.push(`src_ip:${ip}`);
    }
    const route = normRoute(ins.route);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;

    nodes.push({
      id: nextId++,
      layer: 'behavioral_ml',
      timestamp: ins.observed_at,
      ms,
      severity: ins.severity,
      title: `${ins.pattern_class} (score ${ins.anomaly_score})`,
      summary: ins.summary,
      ref_id: ins.id ?? `${ins.subject_kind}:${ins.subject_id}:${ins.pattern_class}`,
      mitre: ins.mitre_techniques ?? [],
      pivots,
    });
  }

  const runtimeNodesCount = nodes.length;
  if (runtimeNodesCount === 0) return [];

  // Open static findings attach to matching runtime nodes without time-window expiry
  const findingNodes: StoryNode[] = [];
  for (const f of input.open_findings ?? []) {
    if (f.status === 'fixed' || f.status === 'retired' || f.status === 'false_positive') continue;
    const pivots: string[] = [];
    if (f.host) pivots.push(`host:${f.host.toLowerCase()}`);
    if (f.image_digest) pivots.push(`image_digest:${f.image_digest.toLowerCase()}`);
    const route = normRoute(f.route);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;
    findingNodes.push({
      id: nextId++,
      layer: 'static_finding',
      timestamp: '',
      ms: 0,
      severity: f.severity,
      title: `Open finding ${f.rule_id}: ${f.title}`,
      summary: `Pre-existing open ${f.severity} finding (${f.rule_id}) matched runtime attack pivots.`,
      ref_id: f.id,
      mitre: [],
      pivots,
      isStaticFinding: true,
    });
  }

  const allNodes = [...nodes, ...findingNodes];
  const uf = new UnionFind(allNodes.length);

  // Index runtime nodes by pivot key
  const byPivot = new Map<string, StoryNode[]>();
  for (const node of nodes) {
    for (const p of node.pivots) {
      pushMultiMap(byPivot, p, node);
    }
  }

  // Union runtime nodes sharing a pivot within windowMs
  for (const group of byPivot.values()) {
    group.sort((a, b) => a.ms - b.ms);
    for (let i = 1; i < group.length; i += 1) {
      const prev = group[i - 1];
      const cur = group[i];
      if (prev && cur && cur.ms - prev.ms <= windowMs) {
        uf.union(prev.id, cur.id);
      }
    }
  }

  // Attach open static findings to matching runtime nodes
  for (const fNode of findingNodes) {
    for (const p of fNode.pivots) {
      const runtimeMatches = byPivot.get(p);
      if (runtimeMatches && runtimeMatches.length > 0 && runtimeMatches[0]) {
        uf.union(runtimeMatches[0].id, fNode.id);
      }
    }
  }

  // Group components
  const components = new Map<number, StoryNode[]>();
  for (const node of allNodes) {
    const root = uf.find(node.id);
    pushMultiMap(components, root, node);
  }

  const stories: CrossLayerAttackStory[] = [];
  for (const members of components.values()) {
    const runtimeMembers = members.filter((m) => !m.isStaticFinding);
    if (runtimeMembers.length === 0) continue;

    const layers: AttackStoryLayer[] = [...new Set(members.map((m) => m.layer))].sort();
    // Keep cross-layer stories OR multi-signal/critical runtime stories
    const isCrossLayer = layers.length >= 2;
    const isNotableSingle =
      runtimeMembers.length >= 2 || runtimeMembers.some((m) => m.severity === 'critical');
    if (!isCrossLayer && !isNotableSingle) continue;

    runtimeMembers.sort((a, b) => a.ms - b.ms);
    const firstSeen = runtimeMembers[0]?.timestamp ?? '';
    const lastSeen = runtimeMembers[runtimeMembers.length - 1]?.timestamp ?? firstSeen;

    // Collect pivots appearing across >= 2 nodes (or all pivots if single node)
    const pivotCounts = new Map<string, number>();
    for (const m of members) {
      for (const p of new Set(m.pivots)) {
        pivotCounts.set(p, (pivotCounts.get(p) ?? 0) + 1);
      }
    }
    const sharedPivots = [...pivotCounts.entries()]
      .filter(([, count]) => count >= 2 || members.length === 1)
      .map(([p]) => p)
      .sort();
    const storyPivots =
      sharedPivots.length > 0 ? sharedPivots : [...pivotCounts.keys()].sort().slice(0, 8);

    const mitreSet = new Set<string>();
    const tacticSet = new Set<string>();
    let maxSev: Severity = 'info';

    const timeline: AttackStoryTimelineEntry[] = [];
    // Static findings first as pre-existing exposure context, then chronological runtime events
    const orderedMembers = [...members.filter((m) => m.isStaticFinding), ...runtimeMembers];
    for (const m of orderedMembers) {
      if (SEVERITY_RANK[m.severity] > SEVERITY_RANK[maxSev]) maxSev = m.severity;
      for (const t of m.mitre) mitreSet.add(t);
      const tactic = inferMitreTactic(m.mitre, m.layer);
      tacticSet.add(tactic);
      timeline.push({
        timestamp: m.timestamp || firstSeen,
        layer: m.layer,
        mitre_tactic: tactic,
        mitre_techniques: [...m.mitre].sort(),
        severity: m.severity,
        title: m.title,
        summary: m.summary,
        ref_id: m.ref_id,
      });
    }

    // Elevate to critical when multi-layer correlation confirms active runtime exploitation
    const hasEdrAndEdge =
      layers.includes('ebpf_edr') &&
      (layers.includes('waf_siem') || layers.includes('static_finding'));
    const storySeverity: Severity =
      hasEdrAndEdge && SEVERITY_RANK[maxSev] >= SEVERITY_RANK.high ? 'critical' : maxSev;

    const killChainStages = KILL_CHAIN_ORDER.filter((stage) => tacticSet.has(stage));
    const mitreList = [...mitreSet].sort();
    const storyKey = sha256LengthPrefixed([
      'attack_story',
      ...storyPivots.slice(0, 12),
      firstSeen.slice(0, 13),
    ]);

    const tempActions: string[] = [];
    const rootActions: string[] = [];
    if (layers.includes('waf_siem')) {
      tempActions.push(
        'Deploy or promote a bounded-TTL temporary WAF rule in audit-then-enforce mode on the targeted route.'
      );
    }
    if (layers.includes('ebpf_edr')) {
      tempActions.push(
        'Isolate the affected host or container workload and snapshot volatile runtime evidence before restart.'
      );
      rootActions.push(
        'Patch the application or container image vulnerability, enforce read-only rootfs, and drop unnecessary Linux capabilities.'
      );
    }
    if (layers.includes('cloud_k8s_siem') || layers.includes('behavioral_ml')) {
      tempActions.push(
        'Revoke active sessions or API tokens for implicated actors and restrict suspicious source IP ranges.'
      );
      rootActions.push(
        'Tighten IAM/RBAC least-privilege policies, enforce MFA/IMDSv2, and verify audit logging integrity.'
      );
    }
    if (layers.includes('static_finding')) {
      rootActions.push(
        'Prioritize and verify the linked open static finding to closure, then retire any temporary WAF mitigation.'
      );
    }
    if (tempActions.length === 0) {
      tempActions.push(
        'Contain impacted identity or network pivot temporarily while verifying scope.'
      );
    }
    if (rootActions.length === 0) {
      rootActions.push(
        'Complete root-cause code or configuration remediation and add regression coverage.'
      );
    }

    const executiveSummary =
      `Correlated ${timeline.length} events across ${layers.length} security layer(s) (${layers.join(', ')}) ` +
      `linked by ${storyPivots.slice(0, 4).join(', ')} from ${firstSeen} to ${lastSeen}. ` +
      `Observed kill-chain stages: ${killChainStages.join(' -> ') || 'unclassified'}.`;

    stories.push({
      story_key: storyKey,
      severity: storySeverity,
      layers_involved: layers,
      shared_pivots: storyPivots,
      kill_chain_stages: killChainStages,
      mitre_techniques: mitreList,
      first_seen_at: firstSeen,
      last_seen_at: lastSeen,
      timeline,
      executive_summary: executiveSummary,
      immediate_temporary_mitigation: {
        classification: 'temporary_mitigation',
        is_remediation: false,
        summary:
          'Apply bounded temporary containment controls to reduce active exposure while root-cause remediation proceeds.',
        actions: tempActions,
        disclaimer: EDR_WAF_DISCLAIMER,
      },
      root_cause_remediation: {
        summary:
          'Eliminate the underlying code, container, or identity weakness and verify closure before retiring temporary controls.',
        actions: rootActions,
      },
    });
  }

  return stories.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.layers_involved.length - a.layers_involved.length;
  });
}

// ---------------------------------------------------------------------------
// 9. Behavioral ML Adapter (Exact 36-Feature Vector Contract)
// ---------------------------------------------------------------------------

/**
 * Exact 36-feature order shared with Panoptes's GPU-trained Behavioral ML model
 * (`packages/core/src/behavioral-ml.ts` and `packages/core/src/behavioral-patterns.ts`).
 */
export const SIEM_BEHAVIORAL_FEATURE_NAMES = [
  'event_count_log1p',
  'window_duration_hours',
  'events_per_hour_log1p',
  'baseline_velocity_ratio',
  'baseline_mad_zscore',
  'peer_velocity_ratio',
  'has_baseline_history',
  'failure_ratio',
  'denied_ratio',
  'auth_failure_count_log1p',
  'distinct_actions_ratio',
  'action_entropy',
  'target_entropy',
  'distinct_targets_log1p',
  'distinct_networks_log1p',
  'distinct_countries_log1p',
  'distinct_asns_log1p',
  'distinct_user_agents_log1p',
  'novel_country_ratio',
  'novel_asn_ratio',
  'novel_network_ratio',
  'threat_list_hit_ratio',
  'circadian_anomaly_score',
  'off_hours_ratio',
  'inter_arrival_cv',
  'beaconing_regularity',
  'burstiness_fano',
  'impossible_travel_score',
  'markov_transition_surprise',
  'kill_chain_depth',
  'priv_action_ratio',
  'exfil_action_ratio',
  'persistence_action_ratio',
  'evasion_destructive_ratio',
  'is_privileged_actor',
  'cross_actor_campaign_signal',
] as const;

export type SiemBehavioralFeatureName = (typeof SIEM_BEHAVIORAL_FEATURE_NAMES)[number];

export interface BehavioralAdaptedEvent {
  readonly at: string;
  readonly source: string;
  readonly layer: 'siem' | 'edr';
  readonly action: string;
  readonly outcome: 'success' | 'failure' | 'denied';
  readonly actor_kind: 'user' | 'api_key' | 'admin' | 'system' | 'anonymous';
  readonly actor_id: string | null;
  readonly target_kind: string | null;
  readonly target_id: string | null;
  readonly ip: string | null;
  readonly country: string | null;
  readonly asn: number | null;
  readonly user_agent: string | null;
  readonly address_lists: readonly string[];
  readonly mitre_techniques: readonly string[];
}

export interface SiemBehavioralBaselineHint {
  readonly mean_events_per_hour?: number | undefined;
  readonly mad_events_per_hour?: number | undefined;
  readonly peer_events_per_hour?: number | undefined;
  readonly usual_hours_utc?: readonly number[] | undefined;
  readonly known_countries?: readonly string[] | undefined;
  readonly known_networks?: readonly string[] | undefined;
  readonly known_asns?: readonly number[] | undefined;
  readonly cross_actor_campaign_signal?: number | undefined;
}

export interface SiemBehavioralWindowOutput {
  readonly subject_kind: 'user' | 'api_key' | 'network' | 'target';
  readonly subject_id: string;
  readonly source: string;
  readonly window_start: string;
  readonly window_end: string;
  readonly event_count: number;
  readonly events: readonly BehavioralAdaptedEvent[];
  readonly feature_names: readonly SiemBehavioralFeatureName[];
  readonly feature_vector: readonly number[];
  readonly named_features: Readonly<Record<SiemBehavioralFeatureName, number>>;
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, value));
}

function normalizedShannonEntropy(counts: Map<string, number>, total: number): number {
  if (total <= 1 || counts.size <= 1) return 0;
  let h = 0;
  for (const c of counts.values()) {
    if (c <= 0) continue;
    const p = c / total;
    h -= p * Math.log2(p);
  }
  const maxH = Math.log2(counts.size);
  return maxH > 0 ? clamp(h / maxH, 0, 1) : 0;
}

function ipToNetworkBucket(ip: string | null): string | null {
  if (!ip) return null;
  const v4 = parseIpv4ToUint32(ip);
  if (v4 !== null) {
    const net = (v4 & 0xffffff00) >>> 0;
    return `${(net >>> 24) & 0xff}.${(net >>> 16) & 0xff}.${(net >>> 8) & 0xff}.0/24`;
  }
  const v6 = parseIpv6ToBigInt(ip);
  if (v6 !== null) {
    return `${(v6 >> 80n).toString(16)}::/48`;
  }
  return null;
}

function mapEdrKindToAction(event: EdrEventInput): string {
  switch (event.event_kind) {
    case 'privilege_change':
      return 'role_change';
    case 'namespace_escape':
    case 'mount_op':
    case 'kernel_module':
      return 'admin_action';
    case 'memfd_exec':
    case 'ptrace':
      return 'cloud_config_changed';
    case 'file_access':
      return event.target_path?.includes('cron') || event.target_path?.includes('systemd')
        ? 'cron_job_changed'
        : 'read';
    case 'network_connect':
      return 'export';
    case 'process_exec':
    case 'container_drift':
      return 'deployment_published';
  }
}

function mapSiemOutcomeToBehavioral(outcome: SiemOutcome): 'success' | 'failure' | 'denied' {
  if (outcome === 'denied' || outcome === 'blocked') return 'denied';
  if (outcome === 'failure') return 'failure';
  return 'success';
}

/**
 * Converts SIEM and eBPF EDR event streams into a unified behavioral window AND exact
 * 36-element feature vector matching Panoptes's GPU-trained Behavioral Intelligence ML model.
 */
export function siemAndEdrToBehavioralWindow(input: {
  readonly subject_kind: 'user' | 'api_key' | 'network' | 'target';
  readonly subject_id: string;
  readonly source?: string | undefined;
  readonly siem_events?: readonly NormalizedSiemEvent[] | undefined;
  readonly edr_events?: readonly EdrEventInput[] | undefined;
  readonly baseline?: SiemBehavioralBaselineHint | undefined;
}): SiemBehavioralWindowOutput {
  const adapted: BehavioralAdaptedEvent[] = [];

  for (const ev of input.siem_events ?? []) {
    const actorLower = (ev.actor ?? '').toLowerCase();
    const isAdminActor =
      actorLower.includes('root') ||
      actorLower.includes('admin') ||
      ev.tags.includes('root_account');
    const isApiActor =
      actorLower.includes('serviceaccount') ||
      actorLower.includes('bot') ||
      actorLower.includes('role/');
    const asnVal =
      isRecord(ev.attrs) && typeof ev.attrs.asn === 'number' && Number.isInteger(ev.attrs.asn)
        ? ev.attrs.asn
        : null;
    const threatLists: string[] = [];
    if (ev.tags.includes('ioc_hit') || ev.tags.includes('threat_intel'))
      threatLists.push('ioc_hit');

    adapted.push({
      at: ev.observed_at,
      source: ev.source_name,
      layer: 'siem',
      action: ev.action,
      outcome: mapSiemOutcomeToBehavioral(ev.outcome),
      actor_kind: isAdminActor ? 'admin' : isApiActor ? 'api_key' : ev.actor ? 'user' : 'anonymous',
      actor_id: ev.actor ?? ev.src_ip ?? null,
      target_kind: ev.category,
      target_id: ev.target ?? ev.http_path ?? ev.host ?? null,
      ip: ev.src_ip ?? ev.dest_ip ?? null,
      country: ev.src_country ?? null,
      asn: asnVal,
      user_agent: ev.user_agent ?? null,
      address_lists: threatLists,
      mitre_techniques: ev.mitre_techniques,
    });
  }

  for (const ev of input.edr_events ?? []) {
    adapted.push({
      at: ev.observed_at,
      source: ev.producer,
      layer: 'edr',
      action: mapEdrKindToAction(ev),
      outcome: 'success',
      actor_kind: ev.uid === 0 ? 'admin' : 'system',
      actor_id: `${ev.host}:uid=${ev.uid}:${ev.comm}`,
      target_kind: ev.event_kind,
      target_id: ev.target_path ?? ev.dest_ip ?? ev.exe ?? ev.comm,
      ip: ev.dest_ip ?? null,
      country: null,
      asn: null,
      user_agent: null,
      address_lists: [],
      mitre_techniques: [],
    });
  }

  adapted.sort((a, b) => a.at.localeCompare(b.at));
  const n = adapted.length;
  const nowIso = new Date().toISOString();
  const windowStart = adapted[0]?.at ?? nowIso;
  const windowEnd = adapted[n - 1]?.at ?? windowStart;
  const timestamps = adapted
    .map((e) => Date.parse(e.at))
    .filter((ms) => !Number.isNaN(ms))
    .sort((a, b) => a - b);

  const rawHours =
    timestamps.length >= 2
      ? ((timestamps[timestamps.length - 1] ?? 0) - (timestamps[0] ?? 0)) / 3_600_000
      : 1;
  const windowDurationHours = clamp(rawHours > 0 ? rawHours : 1, 0.01, 168);
  const eventsPerHour = n / windowDurationHours;

  const base = input.baseline;
  const hasBaseline =
    base?.mean_events_per_hour !== undefined && base.mean_events_per_hour >= 0 ? 1 : 0;
  const baselineVelocityRatio =
    hasBaseline && base?.mean_events_per_hour !== undefined
      ? clamp(eventsPerHour / Math.max(base.mean_events_per_hour, 0.05), 0, 50)
      : 1.0;
  const baselineMadZscore =
    hasBaseline && base?.mean_events_per_hour !== undefined
      ? clamp(
          (eventsPerHour - base.mean_events_per_hour) /
            Math.max(base.mad_events_per_hour ?? 1, 0.25),
          -5,
          25
        )
      : 0;
  const peerVelocityRatio =
    base?.peer_events_per_hour !== undefined
      ? clamp(eventsPerHour / Math.max(base.peer_events_per_hour, 0.05), 0, 50)
      : 1.0;

  let failureCount = 0;
  let deniedCount = 0;
  let authFailureCount = 0;
  let threatHits = 0;
  let offHoursCount = 0;
  let privCount = 0;
  let exfilCount = 0;
  let persistenceCount = 0;
  let evasionCount = 0;
  let privilegedActorScore = 0;

  const actionCounts = new Map<string, number>();
  const targetCounts = new Map<string, number>();
  const networks = new Set<string>();
  const countries = new Set<string>();
  const asns = new Set<number>();
  const userAgents = new Set<string>();
  const knownCountries = new Set((base?.known_countries ?? []).map((c) => c.toUpperCase()));
  const knownNetworks = new Set(base?.known_networks ?? []);
  const knownAsns = new Set(base?.known_asns ?? []);
  let novelCountries = 0;
  let novelNetworks = 0;
  let novelAsns = 0;
  let countrySamples = 0;
  let networkSamples = 0;
  let asnSamples = 0;
  let circadianDistSum = 0;
  const usualHours = base?.usual_hours_utc ?? [];

  const killStages = new Set<number>();
  let impossibleTravelTransitions = 0;
  let transitionOpportunities = 0;
  let rareTransitions = 0;

  for (let i = 0; i < adapted.length; i += 1) {
    const ev = adapted[i];
    if (!ev) continue;
    const actLower = ev.action.toLowerCase();

    if (ev.outcome === 'failure') failureCount += 1;
    if (ev.outcome === 'denied') deniedCount += 1;
    if (
      (ev.outcome === 'failure' || ev.outcome === 'denied') &&
      (actLower.includes('auth') || actLower.includes('login') || actLower.includes('sign_in'))
    ) {
      authFailureCount += 1;
    }
    if (ev.address_lists.length > 0) threatHits += 1;

    actionCounts.set(ev.action, (actionCounts.get(ev.action) ?? 0) + 1);
    if (ev.target_id) targetCounts.set(ev.target_id, (targetCounts.get(ev.target_id) ?? 0) + 1);

    const net = ipToNetworkBucket(ev.ip);
    if (net) {
      networks.add(net);
      networkSamples += 1;
      if (knownNetworks.size > 0 && !knownNetworks.has(net)) novelNetworks += 1;
    }
    if (ev.country) {
      countries.add(ev.country);
      countrySamples += 1;
      if (knownCountries.size > 0 && !knownCountries.has(ev.country)) novelCountries += 1;
    }
    if (ev.asn !== null) {
      asns.add(ev.asn);
      asnSamples += 1;
      if (knownAsns.size > 0 && !knownAsns.has(ev.asn)) novelAsns += 1;
    }
    if (ev.user_agent) userAgents.add(ev.user_agent);

    const d = new Date(ev.at);
    const hourUtc = Number.isNaN(d.getTime()) ? 12 : d.getUTCHours();
    if (hourUtc < 6 || hourUtc >= 22) offHoursCount += 1;
    if (usualHours.length > 0) {
      let minDist = 12;
      for (const uh of usualHours) {
        const diff = Math.abs(hourUtc - uh);
        minDist = Math.min(minDist, Math.min(diff, 24 - diff));
      }
      circadianDistSum += minDist / 12;
    }

    if (ev.actor_kind === 'admin') privilegedActorScore = Math.max(privilegedActorScore, 1);
    else if (ev.actor_kind === 'api_key')
      privilegedActorScore = Math.max(privilegedActorScore, 0.5);

    const isPriv =
      actLower.includes('role') ||
      actLower.includes('iam') ||
      actLower.includes('admin') ||
      actLower.includes('policy') ||
      actLower.includes('privilege') ||
      actLower.includes('exec');
    const isExfil =
      actLower.includes('export') ||
      actLower.includes('getobject') ||
      actLower.includes('bulk_read') ||
      actLower.includes('secret');
    const isPersist =
      actLower.includes('cron') ||
      actLower.includes('key_created') ||
      actLower.includes('createaccesskey') ||
      actLower.includes('systemd') ||
      actLower.includes('clusterrolebinding');
    const isEvasion =
      actLower.includes('stop') ||
      actLower.includes('delete') ||
      actLower.includes('tamper') ||
      actLower.includes('disable') ||
      actLower.includes('rls');

    if (isPriv) {
      privCount += 1;
      killStages.add(2);
    }
    if (isPersist) {
      persistenceCount += 1;
      killStages.add(3);
    }
    if (isEvasion) {
      evasionCount += 1;
      killStages.add(4);
    }
    if (isExfil) {
      exfilCount += 1;
      killStages.add(5);
    }
    if (ev.outcome === 'denied' || actLower.includes('probe')) killStages.add(0);
    if (actLower.includes('login') || actLower.includes('waf') || actLower.includes('exec'))
      killStages.add(1);

    if (i > 0) {
      const prev = adapted[i - 1];
      if (prev) {
        transitionOpportunities += 1;
        const dtSec = (Date.parse(ev.at) - Date.parse(prev.at)) / 1000;
        if (
          prev.country &&
          ev.country &&
          prev.country !== ev.country &&
          dtSec >= 0 &&
          dtSec <= 7200
        ) {
          impossibleTravelTransitions += 1;
        }
        if (prev.action !== ev.action && (isPriv || isPersist || isEvasion || isExfil)) {
          rareTransitions += 1;
        }
      }
    }
  }

  // Cadence & burstiness stats
  let interArrivalCv = 1.0;
  let beaconingRegularity = 0;
  let burstinessFano = 0;
  if (timestamps.length >= 3) {
    const gaps: number[] = [];
    for (let i = 1; i < timestamps.length; i += 1) {
      const diff = ((timestamps[i] ?? 0) - (timestamps[i - 1] ?? 0)) / 1000;
      if (diff >= 0) gaps.push(diff);
    }
    const mean = gaps.reduce((a, b) => a + b, 0) / Math.max(gaps.length, 1);
    if (mean > 0) {
      const variance = gaps.reduce((acc, g) => acc + (g - mean) ** 2, 0) / gaps.length;
      const std = Math.sqrt(variance);
      interArrivalCv = clamp(std / mean, 0, 5);
      if (gaps.length >= 4 && interArrivalCv < 0.35) {
        beaconingRegularity = clamp(1 - interArrivalCv / 0.35, 0, 1);
      }
    }
    // 5-minute bin Fano factor (variance / mean)
    const binCounts = new Map<number, number>();
    const startMs = timestamps[0] ?? 0;
    for (const t of timestamps) {
      const bin = Math.floor((t - startMs) / 300_000);
      binCounts.set(bin, (binCounts.get(bin) ?? 0) + 1);
    }
    const totalBins = Math.max(
      1,
      Math.ceil(((timestamps[timestamps.length - 1] ?? startMs) - startMs) / 300_000) + 1
    );
    const binMean = timestamps.length / totalBins;
    let binVarSum = 0;
    for (const c of binCounts.values()) binVarSum += (c - binMean) ** 2;
    binVarSum += Math.max(0, totalBins - binCounts.size) * binMean ** 2;
    burstinessFano = binMean > 0 ? clamp(binVarSum / totalBins / binMean, 0, 30) : 0;
  }

  const denom = Math.max(n, 1);
  const values: Record<SiemBehavioralFeatureName, number> = {
    event_count_log1p: Math.log1p(n),
    window_duration_hours: windowDurationHours,
    events_per_hour_log1p: Math.log1p(eventsPerHour),
    baseline_velocity_ratio: baselineVelocityRatio,
    baseline_mad_zscore: baselineMadZscore,
    peer_velocity_ratio: peerVelocityRatio,
    has_baseline_history: hasBaseline,
    failure_ratio: clamp(failureCount / denom, 0, 1),
    denied_ratio: clamp(deniedCount / denom, 0, 1),
    auth_failure_count_log1p: Math.log1p(authFailureCount),
    distinct_actions_ratio: clamp(actionCounts.size / denom, 0, 1),
    action_entropy: normalizedShannonEntropy(actionCounts, n),
    target_entropy: normalizedShannonEntropy(
      targetCounts,
      [...targetCounts.values()].reduce((a, b) => a + b, 0)
    ),
    distinct_targets_log1p: Math.log1p(targetCounts.size),
    distinct_networks_log1p: Math.log1p(networks.size),
    distinct_countries_log1p: Math.log1p(countries.size),
    distinct_asns_log1p: Math.log1p(asns.size),
    distinct_user_agents_log1p: Math.log1p(userAgents.size),
    novel_country_ratio:
      knownCountries.size > 0 && countrySamples > 0
        ? clamp(novelCountries / countrySamples, 0, 1)
        : 0,
    novel_asn_ratio: knownAsns.size > 0 && asnSamples > 0 ? clamp(novelAsns / asnSamples, 0, 1) : 0,
    novel_network_ratio:
      knownNetworks.size > 0 && networkSamples > 0
        ? clamp(novelNetworks / networkSamples, 0, 1)
        : 0,
    threat_list_hit_ratio: clamp(threatHits / denom, 0, 1),
    circadian_anomaly_score: usualHours.length > 0 && n > 0 ? clamp(circadianDistSum / n, 0, 1) : 0,
    off_hours_ratio: clamp(offHoursCount / denom, 0, 1),
    inter_arrival_cv: interArrivalCv,
    beaconing_regularity: beaconingRegularity,
    burstiness_fano: burstinessFano,
    impossible_travel_score:
      impossibleTravelTransitions > 0
        ? clamp(
            impossibleTravelTransitions / Math.max(1, Math.min(transitionOpportunities, 3)),
            0,
            1
          )
        : 0,
    markov_transition_surprise:
      transitionOpportunities > 0 ? clamp(rareTransitions / transitionOpportunities, 0, 1) : 0,
    kill_chain_depth: clamp(killStages.size / 6, 0, 1),
    priv_action_ratio: clamp(privCount / denom, 0, 1),
    exfil_action_ratio: clamp(exfilCount / denom, 0, 1),
    persistence_action_ratio: clamp(persistenceCount / denom, 0, 1),
    evasion_destructive_ratio: clamp(evasionCount / denom, 0, 1),
    is_privileged_actor: privilegedActorScore,
    cross_actor_campaign_signal: clamp(base?.cross_actor_campaign_signal ?? 0, 0, 1),
  };

  const vector = SIEM_BEHAVIORAL_FEATURE_NAMES.map((name) => values[name]);

  return {
    subject_kind: input.subject_kind,
    subject_id: input.subject_id,
    source: input.source ?? 'siem_edr_unified',
    window_start: windowStart,
    window_end: windowEnd,
    event_count: n,
    events: adapted,
    feature_names: SIEM_BEHAVIORAL_FEATURE_NAMES,
    feature_vector: vector,
    named_features: values,
  };
}

// ---------------------------------------------------------------------------
// 10. TableRecord Definitions Matching 0084_edr_and_high_volume_siem.sql
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const text = z.string();
const integer = z.int();
const flag = z.boolean();
const sequence = text.regex(SEQUENCE_PATTERN);
const jsonObject = z.record(text, z.unknown());
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const siemEventRow = z.object({
  id: sequence,
  observed_at: time,
  received_at: time,
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: text,
  category: text,
  action: text,
  outcome: z.enum(SIEM_OUTCOMES),
  severity: z.enum(SEVERITIES),
  host: text.nullable(),
  actor: text.nullable(),
  target: text.nullable(),
  src_ip: text.nullable(),
  dest_ip: text.nullable(),
  src_country: text.regex(COUNTRY_PATTERN).nullable(),
  http_method: text.nullable(),
  http_path: text.nullable(),
  http_status: integer.nullable(),
  waf_action: z.enum(SIEM_WAF_ACTIONS).nullable(),
  waf_rule_id: text.nullable(),
  user_agent: text.nullable(),
  message: text.nullable(),
  tags: z.array(text),
  indicators: z.array(text),
  mitre_techniques: z.array(text),
  attrs: jsonObject,
  raw_digest: text.regex(SHA256_HEX_PATTERN),
});

export const siemEventRecordSchema = siemEventRow.extend({
  source_name: outside,
  host: optionalOutside,
  actor: optionalOutside,
  target: optionalOutside,
  http_path: optionalOutside,
  waf_rule_id: optionalOutside,
  user_agent: optionalOutside,
  message: optionalOutside,
  indicators: outside,
  attrs: outside,
});
export type SiemEventRecord = z.output<typeof siemEventRecordSchema>;

export function siemEventFromRow(this: void, input: unknown): SiemEventRecord {
  const row = siemEventRow.parse(input);
  return siemEventRecordSchema.parse({
    ...row,
    source_name: untrusted(row.source_name),
    host: row.host === null ? null : untrusted(row.host),
    actor: row.actor === null ? null : untrusted(row.actor),
    target: row.target === null ? null : untrusted(row.target),
    http_path: row.http_path === null ? null : untrusted(row.http_path),
    waf_rule_id: row.waf_rule_id === null ? null : untrusted(row.waf_rule_id),
    user_agent: row.user_agent === null ? null : untrusted(row.user_agent),
    message: row.message === null ? null : untrusted(row.message),
    indicators: untrustedJson(row.indicators),
    attrs: untrustedJson(row.attrs),
  });
}

const siemRollupHourlyRow = z.object({
  bucket_start: time,
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: text,
  event_count: sequence,
  error_count: sequence,
  blocked_count: sequence,
  high_crit_count: sequence,
  distinct_hosts: integer,
  distinct_actors: integer,
  distinct_src_ips: integer,
  updated_at: time,
});

export const siemRollupHourlySchema = siemRollupHourlyRow.extend({
  source_name: outside,
});
export type SiemRollupHourlyRecord = z.output<typeof siemRollupHourlySchema>;

export function siemRollupHourlyFromRow(this: void, input: unknown): SiemRollupHourlyRecord {
  const row = siemRollupHourlyRow.parse(input);
  return siemRollupHourlySchema.parse({
    ...row,
    source_name: untrusted(row.source_name),
  });
}

const siemIocRow = z.object({
  id: uuid,
  ioc_type: z.enum(SIEM_IOC_TYPES),
  ioc_value: text,
  severity: z.enum(SEVERITIES),
  confidence: integer,
  source: text,
  description: text.nullable(),
  tags: z.array(text),
  active: flag,
  expires_at: time.nullable(),
  created_by_kind: z.enum(ACTOR_KINDS),
  created_by_id: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

export const siemIocRecordSchema = siemIocRow.extend({
  ioc_value: outside,
  source: outside,
  description: optionalOutside,
});
export type SiemIocRecord = z.output<typeof siemIocRecordSchema>;

export function siemIocFromRow(this: void, input: unknown): SiemIocRecord {
  const row = siemIocRow.parse(input);
  return siemIocRecordSchema.parse({
    ...row,
    ioc_value: untrusted(row.ioc_value),
    source: untrusted(row.source),
    description: row.description === null ? null : untrusted(row.description),
  });
}

const siemCorrelationRuleRow = z.object({
  id: uuid,
  rule_key: text,
  title: text,
  description: text,
  severity: z.enum(SEVERITIES),
  enabled: flag,
  builtin: flag,
  definition: jsonObject,
  mitre_techniques: z.array(text),
  last_run_at: time.nullable(),
  hits_24h: integer,
  created_at: time,
  updated_at: time,
});

export const siemCorrelationRuleRecordSchema = siemCorrelationRuleRow.extend({
  title: outside,
  description: outside,
  definition: outside,
});
export type SiemCorrelationRuleRecord = z.output<typeof siemCorrelationRuleRecordSchema>;

export function siemCorrelationRuleFromRow(this: void, input: unknown): SiemCorrelationRuleRecord {
  const row = siemCorrelationRuleRow.parse(input);
  return siemCorrelationRuleRecordSchema.parse({
    ...row,
    title: untrusted(row.title),
    description: untrusted(row.description),
    definition: untrustedJson(row.definition),
  });
}

export const siemRecords = {
  siem_events: {
    row: siemEventRow,
    schema: siemEventRecordSchema,
    fromRow: siemEventFromRow,
    untrusted: [
      'source_name',
      'host',
      'actor',
      'target',
      'http_path',
      'waf_rule_id',
      'user_agent',
      'message',
      'indicators',
      'attrs',
    ],
  },
  siem_rollups_hourly: {
    row: siemRollupHourlyRow,
    schema: siemRollupHourlySchema,
    fromRow: siemRollupHourlyFromRow,
    untrusted: ['source_name'],
  },
  siem_iocs: {
    row: siemIocRow,
    schema: siemIocRecordSchema,
    fromRow: siemIocFromRow,
    untrusted: ['ioc_value', 'source', 'description'],
  },
  siem_correlation_rules: {
    row: siemCorrelationRuleRow,
    schema: siemCorrelationRuleRecordSchema,
    fromRow: siemCorrelationRuleFromRow,
    untrusted: ['title', 'description', 'definition'],
  },
} as const;
