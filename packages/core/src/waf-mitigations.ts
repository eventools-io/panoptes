// Deterministic Smart WAF Rule Suggestion Engine.
// Non-negotiable framing: every WAF or edge rule generated here is a TEMPORARY MITIGATION
// (virtual patch / perimeter control), NEVER a remediation. It does not fix underlying code
// or configuration root causes, does not close findings, and does not pause SLA clocks.
// Pure TypeScript with zero database, filesystem, or network side effects.

import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';
import {
  MITIGATION_CLASSIFICATION,
  MITIGATION_DISCLAIMER,
  NATIVE_WAF_PROVIDERS,
  defaultFollowupPriorityForSeverity,
  falsePositiveRiskSchema,
  maxMitigationTtlDaysForSeverity,
  mitigationKindSchema,
  nativeWafProviderSchema,
  recommendedFollowupBlueprintSchema,
  recommendedFollowupDueDaysForSeverity,
  recommendedMitigationTtlDaysForSeverity,
  type FalsePositiveRisk,
  type MitigationKind,
  type NativeWafProvider,
  type RecommendedFollowupBlueprint,
  type RemediationKind,
} from './remediation-followups.js';
import type { UntrustedText } from './untrusted.js';

export const WAF_ATTACK_CLASSES = [
  'sql_injection',
  'cross_site_scripting',
  'ssrf',
  'path_traversal',
  'command_injection_rce',
  'xxe_xml_injection',
  'auth_bypass_missing_auth',
  'credential_stuffing_rate_abuse',
  'open_redirect',
  'graphql_abuse',
  'sensitive_endpoint_exposure',
  'deserialization_prototype_pollution',
  'crlf_header_smuggling',
  'cors_csrf_guard',
  'cve_http_virtual_patch',
] as const;
export type WafAttackClass = (typeof WAF_ATTACK_CLASSES)[number];
export const wafAttackClassSchema = z.enum(WAF_ATTACK_CLASSES);

export const WAF_HTTP_METHODS = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
] as const;
export type WafHttpMethod = (typeof WAF_HTTP_METHODS)[number];

export type MaybeUntrustedText = string | UntrustedText | null | undefined;
export type MaybeUntrustedJson =
  Readonly<Record<string, unknown>> | UntrustedText | string | null | undefined;

export interface WafFindingInput {
  readonly id?: string | null | undefined;
  readonly rule_id: string;
  readonly source?: string | null | undefined;
  readonly title?: MaybeUntrustedText;
  readonly description?: MaybeUntrustedText;
  readonly remediation?: MaybeUntrustedText;
  readonly location?: MaybeUntrustedJson;
  readonly evidence?: MaybeUntrustedJson;
  readonly asset_key?: string | null | undefined;
  readonly asset_kind?: string | null | undefined;
  readonly severity?: string | null | undefined;
}

export const wafExtractedContextSchema = z.strictObject({
  route_path: z.string().nullable(),
  http_method: z.enum(WAF_HTTP_METHODS).nullable(),
  parameter_name: z.string().nullable(),
  header_name: z.string().nullable(),
  hostname: z.string().nullable(),
  content_type: z.string().nullable(),
  cve_id: z.string().nullable(),
  package_name: z.string().nullable(),
  source_file: z.string().nullable(),
  caveats: z.array(z.string()),
});
export type WafExtractedContext = z.output<typeof wafExtractedContextSchema>;

export const wafProviderRuleSchema = z.strictObject({
  provider: nativeWafProviderSchema,
  provider_label: z.string(),
  mitigation_kind: mitigationKindSchema,
  rule_name: z.string().min(1).max(200),
  target_scope: z.string().min(1).max(500),
  core_expression: z.string().min(1).max(8000),
  audit_action: z.string().min(1).max(120),
  enforce_action: z.string().min(1).max(120),
  audit_expression: z.string().min(1).max(8000),
  enforce_expression: z.string().min(1).max(8000),
  terraform_snippet: z.string().max(8000).nullable(),
  modsecurity_rule_id: z.int().min(990100).max(999999).nullable(),
  false_positive_risk: falsePositiveRiskSchema,
  false_positive_notes: z.array(z.string()).min(1),
  coverage_gaps: z.array(z.string()).min(1),
  rollout_steps: z.array(z.string()).min(1),
  rollback_guidance: z.string().min(1),
  recommended_ttl_days: z.int().min(1).max(90),
});
export type WafProviderRule = z.output<typeof wafProviderRuleSchema>;

export const wafMitigationSuggestionSchema = z.strictObject({
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string().min(1),
  waf_applicable: z.boolean(),
  applicability_reason: z.string().min(1),
  attack_class: wafAttackClassSchema.nullable(),
  mitigation_kind: mitigationKindSchema.nullable(),
  severity: z.enum(SEVERITIES),
  recommended_ttl_days: z.int().min(1).max(90),
  max_ttl_days: z.int().min(1).max(90),
  extracted_context: wafExtractedContextSchema,
  rules: z.array(wafProviderRuleSchema),
  recommended_followup: recommendedFollowupBlueprintSchema,
});
export type WafMitigationSuggestion = z.output<typeof wafMitigationSuggestionSchema>;

export interface WafApplicabilityAssessment {
  readonly waf_applicable: boolean;
  readonly applicability_reason: string;
  readonly attack_class: WafAttackClass | null;
  readonly mitigation_kind: MitigationKind | null;
  readonly non_waf_category:
    | 'leaked_secret'
    | 'supply_chain_ci'
    | 'pqc_crypto'
    | 'desktop_local_binary'
    | 'dev_test_dependency'
    | 'internal_iam_host_db'
    | 'unclassified_non_http'
    | null;
}

// ---------------------------------------------------------------------------
// Secret Scrubbing & Strict ASCII Sanitization (Linear-Time Patterns)
// ---------------------------------------------------------------------------

const REDACTED = '[REDACTED]';

const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|sk-(?:proj|ant|or-v1)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}|age-secret-key-1[a-z0-9]{20,})/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;
const URL_CREDS_RE = /([a-z][a-z0-9+.-]{0,15}:\/\/)([^/\s@:]+:[^/\s@]+)@/gi;
const BEARER_RE = /\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{12,}/gi;
const PEM_RE =
  /-----BEGIN [A-Z0-9 ]{1,40}PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]{1,40}PRIVATE KEY-----/g;
const KV_SECRET_RE =
  /\b(password|passwd|passphrase|secret|client_secret|api_key|apikey|access_key|secret_key|private_key|auth_token|access_token|refresh_token|bearer_token|session_token|signing_key|database_url|connection_string|dsn)[ \t]*([:=])[ \t]*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)/gi;
const LONG_HEX_SECRET_RE = /\b[0-9a-f]{40,}\b/gi;
const QUERY_SECRET_PARAM_RE =
  /([?&](?:token|access_token|api_key|apikey|key|secret|sig|signature|auth|password|passwd)=)([^&#\s]{8,})/gi;

function toPrintableAscii(raw: string, allowNewlines: boolean): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += raw[i] ?? '';
    } else if (allowNewlines && code === 0x0a) {
      out += '\n';
    } else if (code === 0x09 || code === 0x0d || (!allowNewlines && code === 0x0a)) {
      out += ' ';
    }
  }
  return out;
}

/**
 * Scrubs credential shapes, bearer tokens, JWTs, PEM blocks, URL credentials, and
 * non-ASCII/control characters from untrusted evidence strings before inspection or reuse.
 */
export function scrubSensitiveEvidence(raw: string): string {
  const bounded = raw.length > 16_000 ? raw.slice(0, 16_000) : raw;
  const scrubbed = bounded
    .replace(PEM_RE, REDACTED)
    .replace(PREFIXED_SECRET_RE, REDACTED)
    .replace(JWT_RE, REDACTED)
    .replace(URL_CREDS_RE, `$1${REDACTED}@`)
    .replace(BEARER_RE, `Bearer ${REDACTED}`)
    .replace(KV_SECRET_RE, `$1$2${REDACTED}`)
    .replace(QUERY_SECRET_PARAM_RE, `$1${REDACTED}`)
    .replace(LONG_HEX_SECRET_RE, REDACTED);
  return toPrintableAscii(scrubbed, true);
}

export function sanitizeAsciiSingleLine(raw: string, maxLen: number): string {
  const cleaned = toPrintableAscii(scrubSensitiveEvidence(raw), false).replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return cleaned.slice(0, Math.max(1, maxLen)).trim();
}

function looksSecretLike(value: string): boolean {
  if (value.includes(REDACTED)) return true;
  if (scrubSensitiveEvidence(value).includes(REDACTED)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Provider-Specific Escaping Primitives (Defense-in-Depth, Zero Injection)
// ---------------------------------------------------------------------------

function stripNonPrintableAscii(value: string): string {
  return toPrintableAscii(value, false);
}

/** Escapes a string literal for Cloudflare Ruleset Engine Wirefilter double-quoted strings. */
export function escapeWirefilterString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

/** Escapes a string literal for double-quoted YAML scalar values. */
function escapeYamlDoubleQuotedString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

/** Escapes a string literal for Terraform HCL double-quoted strings (including `${` / `%{`). */
export function escapeHclString(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll('${', '$${')
    .replaceAll('%{', '%%{');
}

/** Escapes regex metacharacters for safe literal matching inside PCRE/RE2/Rust regexes. */
function escapeRegexLiteral(value: string): string {
  return stripNonPrintableAscii(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Validates and cleans a string before embedding inside structured AWS WAFv2 JSON objects. */
export function escapeAwsWafJsonString(value: string): string {
  return stripNonPrintableAscii(value);
}

/** Escapes a literal argument inside ModSecurity SecRule quoted operator/action strings. */
export function escapeModSecurityLiteral(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll("'", "\\'")
    .replaceAll('%', '\\%')
    .replaceAll(';', '\\;')
    .replaceAll('#', '\\#');
}

/** Escapes a literal string for safe inclusion inside a ModSecurity PCRE `@rx` regex. */
export function escapeModSecurityRegex(value: string): string {
  const regexEscaped = stripNonPrintableAscii(value).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  return regexEscaped
    .replaceAll('"', '\\"')
    .replaceAll("'", "\\'")
    .replaceAll('%', '\\%')
    .replaceAll(';', '\\;');
}

/**
 * Escapes a literal value for NGINX configuration directives. Strips control chars, whitespace,
 * braces, quotes, semicolons, hashes, backslashes, and NGINX variable `$` expansion.
 */
export function escapeNginxLiteral(value: string): string {
  return stripNonPrintableAscii(value).replace(/[\s;"'`\\${}#]/g, '');
}

/** Escapes a literal string for safe inclusion inside an NGINX regex matcher (`~*`). */
export function escapeNginxRegex(value: string): string {
  const stripped = stripNonPrintableAscii(value).replace(/[\s;"'`{}#]/g, '');
  return stripped.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

/** Escapes a string literal for Google Cloud Armor single-quoted CEL expressions. */
export function escapeCloudArmorCelString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll("'", "\\'");
}

// ---------------------------------------------------------------------------
// Strict Allowlist Context Extraction
// ---------------------------------------------------------------------------

const SAFE_ROUTE_PATH_RE = /^\/[A-Za-z0-9._/-]{0,120}$/;
const SAFE_PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const SAFE_HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9-]{1,63}$/;
const SAFE_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SAFE_CONTENT_TYPE_RE = /^[a-z0-9][a-z0-9.+-]{0,31}\/[a-z0-9][a-z0-9.+-]{0,63}$/;
const SAFE_CVE_RE = /\b(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/i;
const SAFE_PACKAGE_RE = /^(?:@[a-z0-9][a-z0-9._-]{0,63}\/)?[A-Za-z0-9][A-Za-z0-9._-]{0,100}$/;
const SAFE_SOURCE_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,180}$/;

const SOURCE_CODE_EXT_RE =
  /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|kt|rs|rb|cs|cpp|c|h|hpp|swift|tf|tfvars|hcl|yaml|yml|toml|lock|md|txt)$/i;

const SENSITIVE_HTTP_EXT_RE =
  /(?:\/\.env(?:\.[a-z0-9_-]+)?|\/\.git(?:\/[a-z0-9._/-]+)?|\/(?:swagger|openapi)\.(?:json|ya?ml)|\.(?:bak|backup|old|orig|sql|dump|zip|tar\.gz|tgz|swp|phpinfo))$/i;

const DISALLOWED_SYNTAX_CHARS_RE = /[\r\n\0"'`\\;{}()[\]$<>|&*?]/;

function unwrapText(value: MaybeUntrustedText): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.text === 'string') {
    return value.text;
  }
  return '';
}

function unwrapObject(value: MaybeUntrustedJson): Record<string, unknown> {
  if (value === null || value === undefined) return {};
  if (typeof value === 'string') {
    if (value.length > 32_000) return {};
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }
  if ('untrusted' in value && value.untrusted === true && typeof value.text === 'string') {
    return unwrapObject(value.text);
  }
  return value;
}

function readStringField(obj: Record<string, unknown>, keys: readonly string[]): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function normalizeSeverity(raw: string | null | undefined): Severity {
  const lowered = (raw ?? '').trim().toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(lowered)) {
    return lowered as Severity;
  }
  return 'medium';
}

function validateAndNormalizeRoute(
  raw: string,
  caveats: string[],
  allowSensitiveFileExt: boolean
): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;

  // Reject secrets embedded in URLs/paths immediately.
  if (looksSecretLike(trimmed)) {
    caveats.push(
      'Rejected route path containing credential-shaped data; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  // Extract pathname if a full http(s) URL was passed.
  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.pathname;
    } catch {
      caveats.push(
        'Rejected malformed URL route candidate; broadened rule scope to path-generic matching.'
      );
      return null;
    }
  }

  // Strip query string and fragment before validating route path.
  const qIdx = candidate.search(/[?#]/);
  if (qIdx >= 0) {
    candidate = candidate.slice(0, qIdx);
  }

  if (!candidate.startsWith('/')) {
    return null;
  }

  // Reject path traversal or control characters before any normalization.
  if (candidate.includes('..') || candidate.includes('//') || candidate.includes('\0')) {
    caveats.push(
      'Rejected route path containing traversal or control characters; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  // Normalize parameterized framework segments like /api/v1/orders/:id or /api/v1/orders/{orderId}.
  const segments = candidate.split('/');
  const normalizedSegments: string[] = [''];
  let wasParameterized = false;
  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i] ?? '';
    if (seg === '') continue;
    if (
      /^:[A-Za-z_][A-Za-z0-9_]{0,40}$/.test(seg) ||
      /^\{[A-Za-z_][A-Za-z0-9_]{0,40}\}$/.test(seg)
    ) {
      wasParameterized = true;
      break;
    }
    if (DISALLOWED_SYNTAX_CHARS_RE.test(seg) || !/^[A-Za-z0-9._-]+$/.test(seg)) {
      caveats.push(
        'Rejected unsafe route path containing disallowed syntax characters; broadened rule scope to path-generic matching.'
      );
      return null;
    }
    normalizedSegments.push(seg);
  }

  let finalRoute = normalizedSegments.length <= 1 ? '/' : normalizedSegments.join('/');
  if (wasParameterized && finalRoute !== '/' && !finalRoute.endsWith('/')) {
    finalRoute += '/';
  }

  if (
    !allowSensitiveFileExt &&
    SOURCE_CODE_EXT_RE.test(finalRoute) &&
    !SENSITIVE_HTTP_EXT_RE.test(finalRoute)
  ) {
    return null;
  }

  if (!SAFE_ROUTE_PATH_RE.test(finalRoute)) {
    caveats.push(
      'Rejected route path exceeding strict ASCII allowlist; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  if (finalRoute === '/') {
    if (wasParameterized) {
      caveats.push('Route began with a dynamic path parameter; using path-generic scope.');
    }
    return null;
  }

  if (wasParameterized) {
    caveats.push(`Parameterized route segment normalized to static path prefix '${finalRoute}'.`);
  }

  return finalRoute;
}

function validateHttpMethod(raw: string | null): WafHttpMethod | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase();
  if ((WAF_HTTP_METHODS as readonly string[]).includes(upper)) {
    return upper as WafHttpMethod;
  }
  return null;
}

function validateParamName(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (looksSecretLike(trimmed) || DISALLOWED_SYNTAX_CHARS_RE.test(trimmed)) {
    caveats.push('Rejected unsafe parameter name containing disallowed characters.');
    return null;
  }
  if (!SAFE_PARAM_NAME_RE.test(trimmed)) {
    caveats.push('Rejected parameter name outside strict ASCII identifier allowlist.');
    return null;
  }
  return trimmed;
}

function validateHeaderName(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (looksSecretLike(trimmed) || DISALLOWED_SYNTAX_CHARS_RE.test(trimmed)) {
    caveats.push('Rejected unsafe header name containing disallowed characters.');
    return null;
  }
  if (!SAFE_HEADER_NAME_RE.test(trimmed)) {
    caveats.push('Rejected header name outside strict RFC 7230 token allowlist.');
    return null;
  }
  return trimmed;
}

function validateHostname(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  let candidate = raw.trim().toLowerCase();
  if (looksSecretLike(candidate)) {
    caveats.push('Rejected hostname containing credential-shaped data.');
    return null;
  }
  if (/^https?:\/\//i.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname.toLowerCase();
    } catch {
      caveats.push('Rejected malformed URL hostname.');
      return null;
    }
  }
  if (DISALLOWED_SYNTAX_CHARS_RE.test(candidate)) {
    caveats.push('Rejected unsafe hostname containing disallowed syntax characters.');
    return null;
  }
  if (candidate.length > 128 || !SAFE_HOSTNAME_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

function validateContentType(raw: string | null): string | null {
  if (!raw) return null;
  const base = raw.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!SAFE_CONTENT_TYPE_RE.test(base)) return null;
  return base;
}

function extractRouteFromProse(
  text: string,
  caveats: string[]
): {
  method: WafHttpMethod | null;
  route: string | null;
} {
  // Match explicit "POST /api/v1/orders" or "GET /admin/users" patterns.
  const methodRouteMatch = text.match(
    /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[A-Za-z0-9._:/{}-]{1,120})/
  );
  if (methodRouteMatch?.[1] && methodRouteMatch[2]) {
    const method = validateHttpMethod(methodRouteMatch[1]);
    const route = validateAndNormalizeRoute(methodRouteMatch[2], caveats, false);
    if (route) return { method, route };
  }

  // Match explicit sensitive endpoints like /.env, /.git, /actuator, /swagger, /graphql, /api/...
  const pathCandidates = text.match(/(?:^|[\s(`'"])(\/[A-Za-z0-9._:/{}-]{2,120})/g);
  if (pathCandidates) {
    for (const rawMatch of pathCandidates) {
      const cleaned = rawMatch.replace(/^[\s(`'"]/, '').replace(/[.,;:)'"`]+$/, '');
      if (
        /^\/(?:api|v[0-9]+|admin|auth|login|signin|oauth|graphql|webhook|webhooks|internal|debug|metrics|actuator|swagger|api-docs|pprof|phpinfo|server-status|share|upload|uploads|files|download|redirect|callback|proxy|fetch|render|xml|soap|\.env|\.git)(?:\/|$|\.)/i.test(
          cleaned
        )
      ) {
        const route = validateAndNormalizeRoute(cleaned, caveats, true);
        if (route) return { method: null, route };
      }
    }
  }
  return { method: null, route: null };
}

function extractParamFromProse(text: string, caveats: string[]): string | null {
  const match = text.match(
    /\b(?:query\s+)?(?:param(?:eter)?|field)\s+['"`]?([A-Za-z_][A-Za-z0-9_.-]{0,40})['"`]?/i
  );
  if (match?.[1]) {
    return validateParamName(match[1], caveats);
  }
  return null;
}

function extractHeaderFromProse(text: string, caveats: string[]): string | null {
  const knownHeaderMatch = text.match(
    /\b(x-middleware-subrequest|x-original-url|x-rewrite-url|x-forwarded-host|x-forwarded-for|x-http-method-override|transfer-encoding|content-length|origin|referer|sec-fetch-site)\b/i
  );
  if (knownHeaderMatch?.[1]) {
    return validateHeaderName(knownHeaderMatch[1], caveats);
  }
  const genericHeaderMatch = text.match(/\bheader\s+['"`]?([A-Za-z][A-Za-z0-9-]{2,40})['"`]?/i);
  if (genericHeaderMatch?.[1]) {
    return validateHeaderName(genericHeaderMatch[1], caveats);
  }
  return null;
}

/**
 * Safely extracts concrete HTTP route, method, parameter, header, hostname, content-type,
 * and advisory identifiers from untrusted finding fields using strict ASCII allowlists.
 */
export function extractWafContext(finding: WafFindingInput): WafExtractedContext {
  const caveats: string[] = [];
  const location = unwrapObject(finding.location);
  const evidence = unwrapObject(finding.evidence);

  const rawTitle = unwrapText(finding.title);
  const rawDescription = unwrapText(finding.description);
  const scrubbedText = `${scrubSensitiveEvidence(rawTitle)}\n${scrubSensitiveEvidence(rawDescription)}`;

  // 1. Source file path (for root-cause remediation follow-up, never treated as HTTP route unless sensitive endpoint).
  let sourceFile: string | null = null;
  const rawLocationPath = readStringField(location, ['file', 'file_path', 'path']);
  if (
    rawLocationPath &&
    !rawLocationPath.startsWith('/') &&
    SAFE_SOURCE_FILE_RE.test(rawLocationPath)
  ) {
    sourceFile = rawLocationPath;
  }

  // 2. Route path (prefer explicit structured route/endpoint/uri/url fields first).
  let routePath: string | null = null;
  const structuredRoute =
    readStringField(location, ['route', 'endpoint', 'url_path', 'uri', 'url']) ??
    readStringField(evidence, ['route', 'endpoint', 'url_path', 'uri', 'url']);

  if (structuredRoute) {
    routePath = validateAndNormalizeRoute(structuredRoute, caveats, true);
  } else if (rawLocationPath && rawLocationPath.startsWith('/')) {
    routePath = validateAndNormalizeRoute(rawLocationPath, caveats, false);
  }

  // 3. HTTP method.
  let httpMethod =
    validateHttpMethod(readStringField(location, ['method', 'http_method'])) ??
    validateHttpMethod(readStringField(evidence, ['method', 'http_method']));

  if (!routePath || !httpMethod) {
    const proseExtracted = extractRouteFromProse(scrubbedText, caveats);
    if (!routePath && proseExtracted.route) routePath = proseExtracted.route;
    if (!httpMethod && proseExtracted.method) httpMethod = proseExtracted.method;
  }

  // 4. Parameter name.
  const structuredParam =
    readStringField(location, ['parameter', 'param', 'query_param', 'field']) ??
    readStringField(evidence, ['parameter', 'param', 'query_param', 'field']);
  let parameterName = validateParamName(structuredParam, caveats);
  if (!parameterName) {
    parameterName = extractParamFromProse(scrubbedText, caveats);
  }

  // 5. Header name.
  const structuredHeader =
    readStringField(location, ['header', 'header_name']) ??
    readStringField(evidence, ['header', 'header_name']);
  let headerName = validateHeaderName(structuredHeader, caveats);
  if (!headerName) {
    headerName = extractHeaderFromProse(scrubbedText, caveats);
  }

  // 6. Hostname.
  const structuredHost =
    readStringField(location, ['hostname', 'host', 'domain', 'url']) ??
    readStringField(evidence, ['hostname', 'host', 'domain', 'url']);
  let hostname = validateHostname(structuredHost, caveats);
  if (!hostname && finding.asset_key) {
    const assetKind = (finding.asset_kind ?? '').toLowerCase();
    if (
      assetKind === 'domain' ||
      assetKind === 'site' ||
      assetKind === 'edge_function' ||
      assetKind === 'runtime' ||
      assetKind === ''
    ) {
      hostname = validateHostname(finding.asset_key, caveats);
    }
  }
  if (!hostname) {
    const urlMatch = scrubbedText.match(/https?:\/\/([a-z0-9.-]{4,128})/i);
    if (urlMatch?.[1]) {
      hostname = validateHostname(urlMatch[1], caveats);
    }
  }

  // 7. Content-Type.
  const contentType = validateContentType(
    readStringField(location, ['content_type']) ?? readStringField(evidence, ['content_type'])
  );

  // 8. CVE / GHSA ID.
  const cveSource = `${finding.rule_id} ${readStringField(evidence, ['cve', 'advisory_id']) ?? ''} ${scrubbedText}`;
  const cveMatch = cveSource.match(SAFE_CVE_RE);
  const cveId = cveMatch?.[1] ? cveMatch[1].toUpperCase() : null;

  // 9. Package name.
  const rawPkg =
    readStringField(evidence, ['package', 'package_name']) ??
    readStringField(location, ['package']);
  const packageName =
    rawPkg && SAFE_PACKAGE_RE.test(rawPkg) && !looksSecretLike(rawPkg) ? rawPkg : null;

  // Deduplicate caveats cleanly.
  const uniqueCaveats = [...new Set(caveats)];

  return {
    route_path: routePath,
    http_method: httpMethod,
    parameter_name: parameterName,
    header_name: headerName,
    hostname,
    content_type: contentType,
    cve_id: cveId,
    package_name: packageName,
    source_file: sourceFile,
    caveats: uniqueCaveats,
  };
}

// ---------------------------------------------------------------------------
// Honest Applicability Gate & 15-Class Classifier
// ---------------------------------------------------------------------------

const KNOWN_HTTP_WEB_PACKAGES = new Set([
  'next',
  'nextjs',
  'express',
  'fastify',
  'koa',
  'hono',
  'django',
  'flask',
  'fastapi',
  'werkzeug',
  'starlette',
  'rails',
  'actionpack',
  'rack',
  'spring-web',
  'spring-webmvc',
  'spring-security',
  'spring-boot-starter-web',
  'tomcat',
  'apache-tomcat',
  'jetty',
  'netty',
  'struts',
  'struts2-core',
  'nginx',
  'envoy',
  'traefik',
  'caddy',
  'httpd',
  'apache2',
  'apollo-server',
  'graphql',
  'graphql-yoga',
  'multer',
  'busboy',
  'multiparty',
  'formidable',
  'undici',
  'wordpress',
  'drupal',
  'gin',
  'echo',
  'fiber',
  'php',
  'symfony',
  'laravel',
]);

const DEV_OR_BUILD_ONLY_PACKAGES = new Set([
  'vitest',
  'jest',
  'mocha',
  'chai',
  'eslint',
  'prettier',
  'typescript',
  'tsc',
  'tsx',
  'ts-node',
  'babel',
  '@babel/core',
  'storybook',
  'playwright',
  '@playwright/test',
  'cypress',
  'pytest',
  'mypy',
  'ruff',
  'flake8',
  'black',
  'isort',
  'tox',
  'husky',
  'lint-staged',
  'commitlint',
  'nodemon',
  'webpack-cli',
  'rollup',
  'esbuild',
]);

const KNOWN_HTTP_CVES: Readonly<
  Record<string, { header?: string; route?: string; summary: string }>
> = Object.freeze({
  'CVE-2025-29927': {
    header: 'x-middleware-subrequest',
    summary: 'Next.js middleware authorization bypass via x-middleware-subrequest header',
  },
  'CVE-2024-38816': {
    route: '/static/',
    summary: 'Spring Framework functional web path traversal via static resource routing',
  },
  'CVE-2024-4577': {
    summary: 'PHP-CGI argument injection via soft-hyphen query parameters',
  },
  'CVE-2023-44487': {
    summary: 'HTTP/2 Rapid Reset stream cancellation flood',
  },
  'CVE-2023-25690': {
    summary: 'Apache HTTP Server mod_proxy request splitting vulnerability',
  },
});

function isDevOrTestScoped(
  finding: WafFindingInput,
  context: WafExtractedContext,
  combinedLower: string
): boolean {
  const evidence = unwrapObject(finding.evidence);
  const location = unwrapObject(finding.location);
  const scopeVal = (
    readStringField(evidence, ['scope', 'dependency_scope']) ??
    readStringField(location, ['scope', 'dependency_scope']) ??
    ''
  ).toLowerCase();
  if (
    scopeVal === 'dev' ||
    scopeVal === 'development' ||
    scopeVal === 'test' ||
    scopeVal === 'testing' ||
    scopeVal === 'build' ||
    evidence['dev_only'] === true ||
    evidence['is_dev_dependency'] === true
  ) {
    return true;
  }

  const pkgLower = (context.package_name ?? '').toLowerCase();
  if (pkgLower && DEV_OR_BUILD_ONLY_PACKAGES.has(pkgLower)) {
    return true;
  }

  const isDepRule =
    /^(?:osv|trivy_vuln|trivy-vuln|sbom|dependabot|npm|pypi|cargo|go_vuln|sca)[:_-]/i.test(
      finding.rule_id
    ) ||
    finding.asset_kind === 'package' ||
    /\b(?:dev-only|dev dependency|devdependencies|test-only|test dependency|build-time only)\b/.test(
      combinedLower
    );

  if (
    isDepRule &&
    /\b(?:dev-only|dev dependency|devdependencies|test-only|test dependency|build-time only|cli-only|local test runner)\b/.test(
      combinedLower
    )
  ) {
    return true;
  }

  if (
    isDepRule &&
    context.source_file !== null &&
    /(?:^|\/)(?:test|tests|__tests__|fixtures|e2e|scripts)\//i.test(context.source_file) &&
    !context.route_path
  ) {
    return true;
  }

  return false;
}

function classifyHttpAttackClass(
  finding: WafFindingInput,
  context: WafExtractedContext,
  combinedLower: string
): WafAttackClass | null {
  const ruleLower = finding.rule_id.trim().toLowerCase();

  // 1. XXE / XML external entity injection (CWE-611).
  if (
    /\b(?:cwe-611|xxe|xml[-_ ]?external[-_ ]?entity|external[-_ ]?dtd|xml[-_ ]?entity[-_ ]?injection)\b/.test(
      combinedLower
    ) ||
    /<!(?:entity|doctype)\b/i.test(combinedLower)
  ) {
    return 'xxe_xml_injection';
  }

  // 2. CRLF injection / HTTP response splitting / HTTP request smuggling (CWE-113, CWE-444).
  if (
    /\b(?:cwe-113|cwe-444|crlf|http[-_ ]?response[-_ ]?splitting|request[-_ ]?smuggling|http[-_ ]?smuggling|cl\.te|te\.cl|header[-_ ]?splitting|header[-_ ]?injection)\b/.test(
      combinedLower
    )
  ) {
    return 'crlf_header_smuggling';
  }

  // 3. GraphQL abuse (introspection, depth, batching, alias flooding).
  if (
    (/\bgraphql\b/.test(combinedLower) &&
      /\b(?:introspection|__schema|__type|depth|nesting|batch|alias|complexity|dos|abuse|unbounded|query[-_ ]?limit)\b/.test(
        combinedLower
      )) ||
    ruleLower.includes('graphql')
  ) {
    return 'graphql_abuse';
  }

  // 4. Deserialization & prototype pollution (CWE-502, CWE-1321).
  if (
    /\b(?:cwe-502|cwe-1321|deserializ\w*|prototype[-_ ]?pollution|__proto__|constructor\.prototype|objectinputstream|unsafe[-_ ]?unserialize|node-serialize|ro0ab)\b/.test(
      combinedLower
    )
  ) {
    return 'deserialization_prototype_pollution';
  }

  // 5. SSRF (CWE-918).
  if (
    /\b(?:cwe-918|ssrf|server[-_ ]?side[-_ ]?request[-_ ]?forgery|169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254|imds[-_ ]?ssrf)\b/.test(
      combinedLower
    )
  ) {
    return 'ssrf';
  }

  // 6. Path traversal / LFI (CWE-22, CWE-23).
  if (
    /\b(?:cwe-22|cwe-23|path[-_ ]?traversal|directory[-_ ]?traversal|dir[-_ ]?traversal|local[-_ ]?file[-_ ]?inclusion|lfi|arbitrary[-_ ]?file[-_ ]?read)\b/.test(
      combinedLower
    ) ||
    /(?:\.\.\/|%2e%2e)/i.test(combinedLower)
  ) {
    return 'path_traversal';
  }

  // 7. Command injection / RCE / JNDI / Log4Shell / Spring4Shell / Expression injection (CWE-78/94/917).
  if (
    /\b(?:cwe-78|cwe-77|cwe-94|cwe-95|cwe-917|command[-_ ]?injection|os[-_ ]?command|shell[-_ ]?injection|exec[-_ ]?injection|log4shell|cve-2021-44228|cve-2021-45046|jndi|spring4shell|cve-2022-22965|expression[-_ ]?injection|spel[-_ ]?injection|ognl|ssti|template[-_ ]?injection|remote[-_ ]?code[-_ ]?execution)\b/.test(
      combinedLower
    ) ||
    /\$\{jndi:/i.test(combinedLower)
  ) {
    return 'command_injection_rce';
  }

  // 8. SQL injection (CWE-89).
  if (
    /\b(?:cwe-89|sql[-_ ]?injection|sqli|raw[-_ ]?sql[-_ ]?concat|sql[-_ ]?concat|tainted[-_ ]?sql|unsanitized[-_ ]?sql|union\s+select)\b/.test(
      combinedLower
    )
  ) {
    return 'sql_injection';
  }

  // 9. Cross-Site Scripting (CWE-79, CWE-80).
  if (
    /\b(?:cwe-79|cwe-80|xss|cross[-_ ]?site[-_ ]?scripting|dangerouslysetinnerhtml|unsafe[-_ ]?html|innerhtml|html[-_ ]?injection|script[-_ ]?injection)\b/.test(
      combinedLower
    )
  ) {
    return 'cross_site_scripting';
  }

  // 10. Open redirect (CWE-601).
  if (
    /\b(?:cwe-601|open[-_ ]?redirect|unvalidated[-_ ]?redirect|arbitrary[-_ ]?redirect)\b/.test(
      combinedLower
    )
  ) {
    return 'open_redirect';
  }

  // 11. Sensitive endpoint exposure (/.env, /.git, /actuator, /swagger, /debug, /metrics, backup files).
  if (
    /\b(?:sensitive[-_ ]?endpoint|exposed[-_ ]?(?:dotenv|env|git|actuator|swagger|debug|metrics|pprof|backup|phpinfo)|actuator[-_ ]?expos|swagger[-_ ]?expos|debug[-_ ]?endpoint|metrics[-_ ]?expos|backup[-_ ]?file[-_ ]?expos|directory[-_ ]?listing)\b/.test(
      combinedLower
    ) ||
    (context.route_path !== null &&
      /^\/(?:\.env|\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo|server-status)(?:\/|$|\.)/i.test(
        context.route_path
      )) ||
    (context.route_path !== null && SENSITIVE_HTTP_EXT_RE.test(context.route_path))
  ) {
    return 'sensitive_endpoint_exposure';
  }

  // 12. Credential stuffing / brute force / login spray / share probing / API rate abuse.
  if (
    /\b(?:cwe-307|cwe-799|credential[-_ ]?stuffing|brute[-_ ]?force|login[-_ ]?spray|password[-_ ]?spray|share[-_ ]?token[-_ ]?probing|share_verify_failed|sign_in_failed|missing[-_ ]?rate[-_ ]?limit|rate[-_ ]?limit[-_ ]?missing|rate[-_ ]?abuse|api[-_ ]?abuse|otp[-_ ]?brute|scraping[-_ ]?flood|account[-_ ]?enumeration)\b/.test(
      combinedLower
    )
  ) {
    return 'credential_stuffing_rate_abuse';
  }

  // 13. Known HTTP CVE virtual patches (check before generic auth bypass when a known HTTP CVE like CVE-2025-29927 is cited).
  if (context.cve_id && KNOWN_HTTP_CVES[context.cve_id]) {
    return 'cve_http_virtual_patch';
  }

  // 14. Auth bypass / missing auth / auth-parity / JWT alg=none / proxy header spoofing.
  if (
    ruleLower.startsWith('auth-parity:') ||
    ruleLower.startsWith('auth_parity:') ||
    /\b(?:cwe-287|cwe-306|cwe-862|cwe-863|auth[-_ ]?bypass|missing[-_ ]?auth(?:entication|orization)?|unauthenticated[-_ ]?(?:admin|internal|route|endpoint|api)|jwt[-_ ]?alg[-_ =]?none|alg=none|x-original-url|x-rewrite-url|proxy[-_ ]?header[-_ ]?spoof)\b/.test(
      combinedLower
    )
  ) {
    return 'auth_bypass_missing_auth';
  }

  // 15. CORS / CSRF guard.
  if (
    /\b(?:cwe-352|cwe-942|cors[-_ ]?(?:wildcard|misconfig|reflected|credentials|bypass)|access-control-allow-origin|wildcard[-_ ]?origin|reflected[-_ ]?origin|csrf|cross[-_ ]?site[-_ ]?request[-_ ]?forgery|missing[-_ ]?csrf)\b/.test(
      combinedLower
    )
  ) {
    return 'cors_csrf_guard';
  }

  // 16. General HTTP / web framework CVE virtual patch (only when HTTP web framework or explicit HTTP signature exists!).
  if (context.cve_id !== null) {
    const pkgLower = (context.package_name ?? '').toLowerCase();
    const mentionsHttpWebFramework =
      (pkgLower !== '' && KNOWN_HTTP_WEB_PACKAGES.has(pkgLower)) ||
      /\b(?:next\.?js|express|fastify|django|flask|fastapi|rails|spring[-_ ]?web|tomcat|apache[-_ ]?httpd|nginx|envoy|struts|wordpress|drupal|graphql|apollo[-_ ]?server|multipart\/form-data|http\/2|http[-_ ]?request|http[-_ ]?header|web[-_ ]?framework|reverse[-_ ]?proxy)\b/.test(
        combinedLower
      );
    const hasHttpSignal =
      context.route_path !== null ||
      context.header_name !== null ||
      context.content_type !== null ||
      mentionsHttpWebFramework;
    if (hasHttpSignal) {
      return 'cve_http_virtual_patch';
    }
  }

  return null;
}

/**
 * Honest applicability gate deciding whether an HTTP WAF can meaningfully provide
 * a temporary edge mitigation for this finding. Never fabricates WAF rules for
 * non-HTTP classes (leaked Git secrets, CI/build scripts, host/IAM/DB posture,
 * PQC/at-rest crypto, desktop binaries, or dev/test-only dependencies).
 */
export function assessWafApplicability(
  finding: WafFindingInput,
  preExtractedContext?: WafExtractedContext
): WafApplicabilityAssessment {
  const context = preExtractedContext ?? extractWafContext(finding);
  const ruleLower = finding.rule_id.trim().toLowerCase();
  const sourceLower = (finding.source ?? '').trim().toLowerCase();
  const assetKindLower = (finding.asset_kind ?? '').trim().toLowerCase();
  const titleScrubbed = scrubSensitiveEvidence(unwrapText(finding.title));
  const descScrubbed = scrubSensitiveEvidence(unwrapText(finding.description));
  const evidenceScrubbed = scrubSensitiveEvidence(JSON.stringify(unwrapObject(finding.evidence)));
  const combinedLower =
    `${ruleLower}\n${sourceLower}\n${assetKindLower}\n${titleScrubbed}\n${descScrubbed}\n${evidenceScrubbed}`.toLowerCase();

  // Gate 1: Leaked secrets in Git history, source code, or CI artifacts.
  const isExposedHttpDotenv =
    (context.route_path !== null && /^\/(?:\.env|\.git)/i.test(context.route_path)) ||
    /\b(?:exposed[-_ ]?(?:dotenv|env|git)[-_ ]?(?:endpoint|file)|http.*\/\.env|surface:.*dotenv)\b/.test(
      combinedLower
    );
  if (
    !isExposedHttpDotenv &&
    (/^(?:gitleaks|kingfisher|trufflehog|secrets?)[:_-]/.test(ruleLower) ||
      /\b(?:leaked[-_ ]?(?:secret|token|credential|key)|git[-_ ]?history[-_ ]?(?:secret|credential|leak)|hardcoded[-_ ]?(?:secret|credential|password|api[-_ ]?key|token)|aws[-_ ]?access[-_ ]?key[-_ ]?in[-_ ]?repo|github[-_ ]?pat[-_ ]?leaked|committed[-_ ]?private[-_ ]?key)\b/.test(
        combinedLower
      ))
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF cannot revoke or protect secrets already exposed in source code, Git history, or build artifacts. Rotate and revoke the credential immediately and scrub exposed history.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'leaked_secret',
    };
  }

  // Gate 2: PQC / HNDL / at-rest cryptography / key length checks.
  if (
    sourceLower === 'pqc' ||
    /^(?:pqc|hndl[-_]?pqc|crypto[-_]?pqc)[:_-]/.test(ruleLower) ||
    /\b(?:hndl|harvest[-_ ]?now[-_ ]?decrypt[-_ ]?later|post[-_ ]?quantum|cnsa[-_ ]?2(?:\.0)?|rsa[-_ ]?(?:1024|2048)[-_ ]?key|key[-_ ]?length[-_ ]?at[-_ ]?rest|at[-_ ]?rest[-_ ]?encryption|weak[-_ ]?(?:key[-_ ]?length|hash[-_ ]?algorithm|kdf|cipher[-_ ]?at[-_ ]?rest)|kms[-_ ]?key[-_ ]?rotation|md5[-_ ]?password[-_ ]?hash)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF cannot remediate cryptographic key lengths, at-rest encryption algorithms, or post-quantum (HNDL/CNSA 2.0) key exchange migration requirements.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'pqc_crypto',
    };
  }

  // Gate 3: Supply-chain / build / CI / postinstall / GitHub Actions.
  if (
    assetKindLower === 'action_pin' ||
    /^(?:zizmor|actionlint|supply[-_]?chain|cicd)[:_-]/.test(ruleLower) ||
    /\b(?:postinstall|preinstall|npm[-_ ]?install[-_ ]?script|supply[-_ ]?chain[-_ ]?(?:script|build)|unpinned[-_ ]?(?:github[-_ ]?)?action|github[-_ ]?actions?[-_ ]?workflow|workflow[-_ ]?script[-_ ]?injection|typosquat|lockfile[-_ ]?integrity)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF only inspects inbound runtime HTTP traffic and cannot block malicious build scripts, postinstall hooks, or unpinned CI/CD actions executed during build time.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'supply_chain_ci',
    };
  }

  // Gate 4: Desktop / local binary / Electron / updater checks.
  if (
    /^(?:desktop|electron|updater|local[-_]?binary)[:_-]/.test(ruleLower) ||
    /\b(?:desktop[-_ ]?(?:binary|updater|app|release)|local[-_ ]?binary[-_ ]?check|code[-_ ]?signing|macos[-_ ]?notarization|electron[-_ ]?(?:preload|nodeintegration|updater)|quarantine[-_ ]?attribute|auto[-_ ]?updater[-_ ]?signature)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'Desktop binary integrity, code-signing, and local workstation updater checks execute outside the reach of a server-side HTTP WAF.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'desktop_local_binary',
    };
  }

  // Gate 5: Dev-only / test-only / build-only SBOM dependencies.
  if (isDevOrTestScoped(finding, context, combinedLower)) {
    return {
      waf_applicable: false,
      applicability_reason:
        'Dev-only, test-only, or build-time dependencies are not exposed to production inbound HTTP traffic and cannot be virtual-patched by a WAF. Upgrade or remove the dependency directly.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'dev_test_dependency',
    };
  }

  // Gate 6: Internal-only IAM, host CIS, OS permissions, K8s RBAC, Postgres RLS/catalog.
  const isStrictlyInternalPostureRule =
    /^(?:cis|iam|host|ssh|sudoers|k8s[-_]?rbac|kube[-_]?bench|pod[-_]?security|pg|postgres|rls|catalog|security[-_]?monitor|prowler|tfsec|checkov)[:_-]/.test(
      ruleLower
    ) ||
    /\b(?:cis[-_ ]?(?:benchmark|host|linux|permission)|internal[-_ ]?only[-_ ]?iam|iam[-_ ]?(?:wildcard|overprivileged|role[-_ ]?policy|trust[-_ ]?policy)|host[-_ ]?file[-_ ]?permission|ssh[-_ ]?root[-_ ]?login|sudoers|k8s[-_ ]?rbac|privileged[-_ ]?(?:pod|container)|catalog[-_ ]?rls[-_ ]?disabled|row[-_ ]?level[-_ ]?security|security[-_ ]?definer[-_ ]?search_path|s3[-_ ]?bucket[-_ ]?encryption|ebs[-_ ]?unencrypted)\b/.test(
      combinedLower
    );

  if (isStrictlyInternalPostureRule) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF operates at Layer-7 HTTP ingress and cannot enforce host OS permissions, cloud IAM policies, Kubernetes RBAC, or database row-level security controls.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'internal_iam_host_db',
    };
  }

  // Classify concrete HTTP/edge attack class.
  const attackClass = classifyHttpAttackClass(finding, context, combinedLower);

  // If asset is explicitly non-HTTP internal infrastructure and no clear HTTP attack class matched, reject honestly.
  const internalAssetKinds = new Set([
    'iam_principal',
    'host',
    'vm_instance',
    'k8s_cluster',
    'k8s_workload',
    'storage_bucket',
    'cloud_account',
    'database_object',
  ]);
  if (attackClass === null) {
    if (
      internalAssetKinds.has(assetKindLower) ||
      sourceLower === 'cloud_posture' ||
      sourceLower === 'posture'
    ) {
      return {
        waf_applicable: false,
        applicability_reason:
          'This infrastructure or posture finding does not present a Layer-7 HTTP request pattern that an edge WAF can safely intercept. Remediate the underlying configuration directly.',
        attack_class: null,
        mitigation_kind: null,
        non_waf_category: 'internal_iam_host_db',
      };
    }
    if (context.cve_id !== null || assetKindLower === 'package') {
      return {
        waf_applicable: false,
        applicability_reason:
          'This package or advisory finding lacks a concrete inbound HTTP request signature suitable for edge WAF virtual patching. Prioritize upgrading the affected dependency directly.',
        attack_class: null,
        mitigation_kind: null,
        non_waf_category: 'dev_test_dependency',
      };
    }
    return {
      waf_applicable: false,
      applicability_reason:
        'No concrete HTTP/Layer-7 attack vector was identified for this finding. Rather than generating an overly broad or speculative WAF rule, track and complete the root-cause fix directly.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'unclassified_non_http',
    };
  }

  const mitigationKind: MitigationKind =
    attackClass === 'credential_stuffing_rate_abuse'
      ? 'rate_limit'
      : attackClass === 'sensitive_endpoint_exposure'
        ? 'edge_block'
        : 'waf_rule';

  return {
    waf_applicable: true,
    applicability_reason: buildApplicableReason(attackClass, context),
    attack_class: attackClass,
    mitigation_kind: mitigationKind,
    non_waf_category: null,
  };
}

function buildApplicableReason(attackClass: WafAttackClass, context: WafExtractedContext): string {
  const scopeNote = context.route_path
    ? `scoped to route '${context.route_path}'`
    : 'using path-generic HTTP request inspection (narrow to the affected route before enforcing)';
  const label = ATTACK_CLASS_METADATA[attackClass].label;
  return `Inbound HTTP edge traffic for ${label} can be temporarily filtered at the WAF layer (${scopeNote}) to reduce immediate external exposure while the root-cause code or configuration fix is implemented.`;
}

// ---------------------------------------------------------------------------
// Attack-Class Metadata, False-Positive Risk, Coverage Gaps, & Follow-Ups
// ---------------------------------------------------------------------------

interface AttackClassSpec {
  readonly label: string;
  readonly shortSlug: string;
  readonly baseFalsePositiveRisk: FalsePositiveRisk;
  readonly remediationKind: RemediationKind;
  readonly falsePositiveNotes: readonly string[];
  readonly coverageGaps: readonly string[];
  readonly rootCauseTemplate: string;
  readonly fixPlanTemplate: string;
  readonly verificationTemplate: string;
}

const ATTACK_CLASS_METADATA: Readonly<Record<WafAttackClass, AttackClassSpec>> = Object.freeze({
  sql_injection: {
    label: 'SQL injection (CWE-89)',
    shortSlug: 'sqli',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Free-text search inputs, SQL documentation editors, or analytics query fields can match SQL keyword signatures.',
      'Validate in audit/log mode across real traffic before promoting to block mode.',
    ],
    coverageGaps: [
      'Cannot catch second-order SQL injection already persisted in database tables.',
      'JSON-nested, encoded, or blind boolean/timing payloads may evade signature matching.',
      'Does not remediate raw SQL concatenation or protect internal east-west calls bypassing the edge WAF.',
    ],
    rootCauseTemplate:
      'Untrusted HTTP input reaches a SQL statement without strict parameterization or query-builder binding.',
    fixPlanTemplate:
      'Replace string concatenation/interpolation in database queries with parameterized queries or prepared statements, enforce strict schema validation on input types, and verify least-privilege DB roles.',
    verificationTemplate:
      'Confirm parameterized query unit/integration tests pass, run Panoptes static scan (`opengrep`) with zero remaining SQLi hits on the affected file/route, and retire the temporary WAF rule.',
  },
  cross_site_scripting: {
    label: 'Cross-site scripting (CWE-79)',
    shortSlug: 'xss',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Rich-text editors, Markdown previews, or CMS endpoints accepting HTML snippets may trigger XSS signatures.',
      'Scope the rule to the affected route/parameter and observe in audit mode for 24-72 hours.',
    ],
    coverageGaps: [
      'Cannot intercept DOM-based XSS payloads delivered strictly inside client-side URL hash fragments (#...) that never reach the edge.',
      'Does not sanitize stored XSS payloads already persisted in storage or defend against browser mutation-XSS quirks.',
      'Does not replace contextual output encoding or a strict Content-Security-Policy.',
    ],
    rootCauseTemplate:
      'Untrusted input is rendered into an HTML, attribute, or script sink without contextual escaping or allowlisted HTML sanitization.',
    fixPlanTemplate:
      'Eliminate unsafe sinks (`innerHTML`, `dangerouslySetInnerHTML`, unescaped template interpolation), apply contextual output encoding or an audited sanitizer, and enforce a strict Content-Security-Policy.',
    verificationTemplate:
      'Verify XSS regression tests escape `<script>` / event-handler payloads cleanly, re-run Panoptes code scan confirming the finding is absent, and retire the temporary WAF rule.',
  },
  ssrf: {
    label: 'Server-side request forgery (CWE-918)',
    shortSlug: 'ssrf',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Diagnostic or infrastructure inventory endpoints that intentionally submit internal hostnames or IP ranges may match.',
      'Restrict to the URL-accepting route/parameter and stage in audit mode first.',
    ],
    coverageGaps: [
      'Cannot stop DNS rebinding, HTTP 302 redirects from attacker-controlled public domains to internal IPs, or alternate IP encodings (octal/hex/IPv6-mapped).',
      'Does not enforce outbound egress controls or IMDSv2 hop limits on the application host.',
      'Does not protect internal job workers executing outbound fetches without traversing the edge WAF.',
    ],
    rootCauseTemplate:
      'Server-side outbound HTTP client fetches user-controlled URLs without host allowlists, redirect blocking, and resolved DNS IP range validation.',
    fixPlanTemplate:
      'Enforce explicit HTTPS + domain allowlists, disable or re-validate every redirect hop, resolve DNS before connecting and block private/loopback/link-local/metadata IPv4 and IPv6 ranges, and enforce IMDSv2.',
    verificationTemplate:
      'Verify SSRF guard unit tests reject `169.254.169.254`, `127.0.0.1`, `[::1]`, RFC1918, and redirect-to-metadata probes, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  path_traversal: {
    label: 'Path traversal / LFI (CWE-22)',
    shortSlug: 'path-traversal',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Rarely triggers on standard APIs, though endpoints passing relative Git diff paths or file globs in query parameters may match.',
      'Observe in audit mode first before blocking.',
    ],
    coverageGaps: [
      'Double-encoded, Unicode overlong, or backend-specific path separators can bypass edge normalization if origin decoding differs.',
      'Cannot prevent symlink traversal or archive-extraction Zip Slip inside backend workers.',
      'Does not replace canonical path resolution against an allowlisted base directory.',
    ],
    rootCauseTemplate:
      'User-supplied file or path input is joined into filesystem operations without canonical root containment or opaque ID mapping.',
    fixPlanTemplate:
      'Map file downloads to opaque IDs or validate resolved `path.resolve(baseDir, input)` stays strictly within `baseDir` (rejecting symlinks and `..` segments), and enforce strict filename allowlists.',
    verificationTemplate:
      'Confirm path-containment tests reject `../`, `%2e%2e%2f`, absolute paths, and symlink escapes, re-run Panoptes scan with zero hits, and retire the temporary WAF rule.',
  },
  command_injection_rce: {
    label: 'Command / expression injection & RCE (CWE-78/94)',
    shortSlug: 'cmd-rce',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Developer tools, CI webhook payloads, or code-snippet endpoints containing shell metacharacters or `${...}` syntax can trigger matches.',
      'Start in audit/log mode and restrict to the affected endpoint before blocking.',
    ],
    coverageGaps: [
      'Obfuscated shell/expression payloads, base64-wrapped arguments, or multi-step payloads in JSON/multipart bodies can bypass edge regexes.',
      'Does not eliminate unsafe `exec`/`eval`/template execution or upgrade vulnerable logging/framework libraries (e.g. Log4j/Spring).',
      'Does not protect internal queues or non-HTTP workers invoking the vulnerable code path.',
    ],
    rootCauseTemplate:
      'Untrusted input reaches an OS command shell, dynamic code evaluator, or unsafe template/JNDI expression parser.',
    fixPlanTemplate:
      'Replace shell invocation with `execFile`/`spawn` using argument arrays and `shell: false`, remove dynamic expression/JNDI evaluation on untrusted data, and upgrade any vulnerable framework packages.',
    verificationTemplate:
      'Verify unit tests pass with metacharacter and expression inputs treated strictly as data, confirm Panoptes scanner and dependency checks pass clean, and retire the temporary WAF rule.',
  },
  xxe_xml_injection: {
    label: 'XML external entity (XXE) injection (CWE-611)',
    shortSlug: 'xxe',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Legitimate XML uploads containing benign `<!DOCTYPE` declarations (such as SVG or legacy SOAP schemas) may match.',
      'Stage in audit mode and verify XML partner integrations before enabling block mode.',
    ],
    coverageGaps: [
      'Compressed, chunked, UTF-16/UTF-32 encoded, or multipart-embedded XML bodies exceeding WAF body inspection limits can bypass edge inspection.',
      'Cloud Armor CEL rules cannot inspect arbitrary XML request bodies beyond preconfigured WAF signatures.',
      'Does not disable external entity resolution inside backend XML parsers or offline document processors.',
    ],
    rootCauseTemplate:
      'Backend XML parser permits DOCTYPE declarations or external entity/DTD resolution on untrusted XML input.',
    fixPlanTemplate:
      'Disable DOCTYPE declarations and external entity/DTD loading in every XML parser configuration (e.g. `disallow-doctype-decl`, `defusedxml`), or migrate the endpoint to JSON.',
    verificationTemplate:
      'Confirm XML parser integration tests reject `<!DOCTYPE` / `<!ENTITY` payloads without outbound network or file access, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  auth_bypass_missing_auth: {
    label: 'Authentication / authorization bypass',
    shortSlug: 'auth-bypass',
    baseFalsePositiveRisk: 'high',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Blocking or gating a route at the edge can disrupt legitimate health checks, webhooks, or unauthenticated callbacks if route scope is imprecise.',
      'Header-spoofing blocks (`X-Original-URL`, `X-Rewrite-URL`) have low false-positive risk, whereas edge access blocks on routes require careful allowlist review.',
    ],
    coverageGaps: [
      'A WAF cannot evaluate application-level tenant ownership, object-level authorization (BOLA/IDOR), or fine-grained RBAC rules.',
      'Cannot protect internal service-to-service traffic calling the origin directly without traversing the edge.',
      'Header stripping/blocking mitigates proxy-header bypasses only; missing auth middleware or broken JWT verification remains vulnerable until patched in code.',
    ],
    rootCauseTemplate:
      'Sensitive route lacks mandatory authentication/authorization middleware, trusts spoofable proxy headers, or accepts insecure token algorithms (`alg=none`).',
    fixPlanTemplate:
      'Attach central authentication and authorization middleware to the route, pin explicit JWT signature algorithms, reject untrusted rewrite headers at the reverse proxy, and add dual-principal authorization tests.',
    verificationTemplate:
      'Confirm unauthenticated and cross-tenant requests return 401/403 in integration tests, re-run Panoptes `auth-parity` analyzer with zero hits, and retire the temporary WAF rule.',
  },
  credential_stuffing_rate_abuse: {
    label: 'Credential stuffing / brute force / rate abuse',
    shortSlug: 'rate-abuse',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Corporate NAT gateways, mobile carrier CGNAT, or automated CI monitors sharing one egress IP can trigger per-IP rate limits.',
      'Start in audit/log/dry-run mode to calibrate per-minute thresholds and prefer managed challenge over hard 403/429 blocks on login routes.',
    ],
    coverageGaps: [
      'Distributed residential-proxy botnets can stay beneath per-IP rate thresholds.',
      'Does not prevent replay of already-stolen session tokens or replace per-account lockout, MFA/passkeys, and breached-password checks.',
    ],
    rootCauseTemplate:
      'Authentication, share-verification, or public API route lacks bounded rate limiting, exponential backoff, and brute-force throttling.',
    fixPlanTemplate:
      'Implement application-level rate limiting keyed by account/token and IP, enforce MFA/passkeys and constant-time credential verification, and add lockout/alert telemetry.',
    verificationTemplate:
      'Verify automated burst tests trigger application-layer 429 responses and security telemetry without relying on edge rate limits, then tune or retire the temporary WAF rule.',
  },
  open_redirect: {
    label: 'Open redirect (CWE-601)',
    shortSlug: 'open-redirect',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'OAuth/OIDC callback endpoints that legitimately pass allowlisted absolute `redirect_uri` values will match external-scheme redirect filters.',
      'Scope strictly to the vulnerable route/parameter and audit matching URLs for 24-72 hours before enforcing.',
    ],
    coverageGaps: [
      'Protocol-relative (`//evil.example`), backslash (`\\\\evil.example`), `@`-authority, or double-encoded redirect tricks may evade naive pattern checks.',
      'Does not fix application redirect validation logic or protect internal redirect helpers.',
    ],
    rootCauseTemplate:
      'Application redirects users using an unvalidated query or body parameter without restricting targets to relative paths or an explicit allowlist of origins.',
    fixPlanTemplate:
      'Restrict redirect targets to safe relative paths (starting with a single `/` and not `//` or `/\\`) or match parsed `URL.origin` against an explicit static allowlist.',
    verificationTemplate:
      'Confirm redirect unit tests reject `https://evil.example`, `//evil.example`, `/\\evil.example`, and `javascript:` inputs, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  graphql_abuse: {
    label: 'GraphQL introspection & query abuse',
    shortSlug: 'graphql-abuse',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Developer GraphiQL/Apollo Explorer tools or schema-sync CI jobs querying `__schema` will match introspection blocks.',
      'Observe in audit mode first and restrict introspection strictly to non-production or authenticated admin tools.',
    ],
    coverageGaps: [
      'WAF string inspection cannot compute exact GraphQL AST query cost, recursive fragment expansion, or resolver N+1 fan-out.',
      'Large or compressed GraphQL payloads exceeding WAF body inspection limits can bypass edge inspection.',
    ],
    rootCauseTemplate:
      'GraphQL server exposes schema introspection in production and/or lacks persisted queries, maximum depth, alias limits, and query cost enforcement.',
    fixPlanTemplate:
      'Disable GraphQL introspection in production, enforce maximum query depth, alias/batch limits, and query-complexity validation in the GraphQL server, or adopt persisted queries.',
    verificationTemplate:
      'Verify production GraphQL endpoint rejects `__schema` introspection, deep nested queries, and oversized batch arrays directly at the application layer, then retire the temporary WAF rule.',
  },
  sensitive_endpoint_exposure: {
    label: 'Sensitive endpoint or artifact exposure',
    shortSlug: 'sensitive-path',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Internal observability scrapers hitting `/metrics` or `/actuator/health` through the public edge may match if they do not use a private listener.',
      'Confirm monitoring traffic paths in audit mode before enforcing a 403 edge block.',
    ],
    coverageGaps: [
      'Blocking at the edge leaves the sensitive file or debug route reachable on the origin host or internal network.',
      'Path normalization differences, trailing slashes, or alternate virtual hosts can expose the same origin path if not removed at the server.',
    ],
    rootCauseTemplate:
      'Sensitive operational, source-control, documentation, or backup endpoints (such as `/.env`, `/.git`, `/actuator`, `/swagger`, `/debug`, `/metrics`) are served on a public listener.',
    fixPlanTemplate:
      'Remove secret/backup artifacts from web roots, disable debug/Swagger endpoints in production, bind `/metrics` and `/actuator` exclusively to private loopback/admin listeners, and rotate any exposed secrets.',
    verificationTemplate:
      'Verify direct origin requests return 404/403 without the edge WAF in front, confirm Panoptes surface check passes clean, and retire the temporary WAF rule.',
  },
  deserialization_prototype_pollution: {
    label: 'Unsafe deserialization / prototype pollution (CWE-502/1321)',
    shortSlug: 'deser-proto',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Payloads discussing JavaScript objects or serialized blobs in code-review or telemetry APIs can trigger `__proto__` or serialized-header signatures.',
      'Stage in audit mode on the affected route before enforcing.',
    ],
    coverageGaps: [
      'Unicode-escaped JSON keys (`\\u005f\\u005fproto\\u005f\\u005f`), compressed bodies, or non-standard serialization formats can bypass edge string inspection.',
      'Does not replace safe JSON parsing, `Object.create(null)` maps, or removal of unsafe native deserializers.',
    ],
    rootCauseTemplate:
      'Application merges untrusted object keys into JavaScript prototypes or deserializes untrusted binary/structured streams without strict schema validation.',
    fixPlanTemplate:
      'Replace unsafe merge helpers and native deserializers with strict Zod/schema validation, explicitly reject `__proto__`/`constructor`/`prototype` keys, and upgrade vulnerable libraries.',
    verificationTemplate:
      'Confirm fuzz and unit tests reject prototype-pollution keys and untrusted serialized payloads cleanly, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  crlf_header_smuggling: {
    label: 'CRLF injection / HTTP request smuggling (CWE-113/444)',
    shortSlug: 'crlf-smuggling',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Standards-compliant HTTP clients never send conflicting `Transfer-Encoding` and `Content-Length` headers or raw CRLF sequences in header values.',
      'Stage briefly in audit mode to confirm no legacy proxy emits malformed headers.',
    ],
    coverageGaps: [
      'Proxy-to-origin HTTP/1.1 keep-alive desynchronization behind the WAF or HTTP/2-to-HTTP/1.1 downgrade mismatches cannot be fixed solely by a custom edge rule.',
      'Does not sanitize server-side header writers that concatenate unsanitized newlines into response headers.',
    ],
    rootCauseTemplate:
      'Reverse proxy or application allows unvalidated CR/LF characters in HTTP headers or disagrees with upstream proxies on `Content-Length` / `Transfer-Encoding` framing.',
    fixPlanTemplate:
      'Strip or reject `\\r`/`\\n` in all outbound response headers, standardize HTTP/2 end-to-end or strict RFC 9112 framing across proxy and origin, and upgrade vulnerable HTTP server versions.',
    verificationTemplate:
      'Verify protocol-conformance and header-injection tests reject CR/LF and conflicting CL/TE requests at the origin, re-run Panoptes checks, and retire the temporary WAF rule.',
  },
  cors_csrf_guard: {
    label: 'CORS misconfiguration / missing CSRF protection',
    shortSlug: 'cors-csrf',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Legitimate cross-origin SPAs, mobile webviews, or server-to-server webhooks without a matching `Origin` header can be blocked if not allowlisted.',
      'Always observe matching `Origin` values in audit/log mode for 24-72 hours before enforcing.',
    ],
    coverageGaps: [
      'Does not fix overly permissive origin-reflection headers emitted by the origin server on `GET` responses or preflight requests.',
      'Cannot replace SameSite cookies, cryptographic CSRF tokens, or explicit origin allowlists in application middleware.',
    ],
    rootCauseTemplate:
      'Mutating endpoints lack strict `Origin`/CSRF validation or reflect arbitrary origins alongside `Access-Control-Allow-Credentials: true`.',
    fixPlanTemplate:
      'Configure an explicit static allowlist of trusted origins, never combine wildcard/reflected `Origin` with credentials, enforce `SameSite=Lax`/`Strict` cookies, and require CSRF tokens or `Sec-Fetch-Site` verification on state-changing routes.',
    verificationTemplate:
      'Verify cross-origin mutating requests from untrusted origins are rejected with 403 at the application layer and preflight responses omit untrusted origins, then retire the temporary WAF rule.',
  },
  cve_http_virtual_patch: {
    label: 'HTTP framework / web server CVE virtual patch',
    shortSlug: 'http-cve',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'dependency_upgrade',
    falsePositiveNotes: [
      'Virtual-patch signatures may match legitimate framework internal headers or edge-case content types if deployed without staging.',
      'Monitor audit/log hits for 24-72 hours and expedite the vendor package upgrade rather than relying on the edge signature.',
    ],
    coverageGaps: [
      'A virtual patch only blocks known public exploit indicators for this CVE and cannot protect against variant payloads or non-edge entry points.',
      'The vulnerable package/framework remains installed until upgraded and redeployed.',
    ],
    rootCauseTemplate:
      'Deployed HTTP framework or web-server package version contains a known vulnerability (CVE) reachable via inbound HTTP requests.',
    fixPlanTemplate:
      'Upgrade the affected framework or web-server dependency to the vendor-fixed release, rebuild and redeploy artifacts, and confirm the vulnerable version is absent from SBOM/lockfiles.',
    verificationTemplate:
      'Verify lockfile/container image SBOM and Panoptes vulnerability scan (`trivy`/`osv-scanner`) report the fixed package version with zero matching CVE findings, then retire the temporary WAF rule.',
  },
});

function bumpFalsePositiveRisk(risk: FalsePositiveRisk): FalsePositiveRisk {
  if (risk === 'low') return 'medium';
  if (risk === 'medium') return 'high';
  return 'high';
}

function stableHash32(input: string): number {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function computeModSecurityRuleId(
  attackClass: WafAttackClass,
  ruleId: string,
  targetScope: string
): number {
  const classIndex = WAF_ATTACK_CLASSES.indexOf(attackClass);
  const base = 990100 + Math.max(0, classIndex) * 50;
  const offset = stableHash32(`${attackClass}|${ruleId}|${targetScope}`) % 50;
  return base + offset;
}

// ---------------------------------------------------------------------------
// Provider Rule Builders (Cloudflare, AWS WAFv2, ModSecurity, NGINX, Cloud Armor)
// ---------------------------------------------------------------------------

interface AttackSignatureSpec {
  readonly wirefilterCondition: string;
  readonly celCondition: string;
  readonly modsecVariable: string;
  readonly modsecOperator: string;
  readonly modsecTransforms: string;
  readonly modsecPhase: 1 | 2;
  readonly modsecPreChain?:
    | { readonly variable: string; readonly operator: string; readonly transforms: string }
    | undefined;
  readonly nginxConditionDescription: string;
  readonly nginxRegexPattern: string;
  readonly nginxTargetVar: '$request_uri' | '$args' | '$http_header' | '$request_method';
  readonly nginxHeaderVar: string | null;
  readonly awsStatement: Record<string, unknown>;
  readonly awsTerraformCoreLines: readonly string[];
  readonly cloudflareEnforceAction: 'block' | 'managed_challenge';
  readonly awsEnforceAction: 'Block' | 'Challenge';
  readonly isRateLimit: boolean;
}

function buildTargetScope(context: WafExtractedContext): string {
  const parts: string[] = [];
  if (context.hostname) parts.push(`host=${context.hostname}`);
  if (context.http_method) parts.push(`method=${context.http_method}`);
  if (context.route_path) {
    parts.push(`path=${context.route_path}`);
  } else {
    parts.push('path=/* (unscoped - narrow before enforcing)');
  }
  if (context.parameter_name) parts.push(`param=${context.parameter_name}`);
  if (context.header_name) parts.push(`header=${context.header_name}`);
  if (context.cve_id) parts.push(`cve=${context.cve_id}`);
  return sanitizeAsciiSingleLine(parts.join(' '), 500);
}

function buildRuleName(
  provider: NativeWafProvider,
  attackClass: WafAttackClass,
  context: WafExtractedContext
): string {
  const slug = ATTACK_CLASS_METADATA[attackClass].shortSlug;
  const routeSuffix = context.route_path
    ? context.route_path
        .replace(/[^A-Za-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 48)
    : 'generic';
  const cveSuffix = context.cve_id ? `-${context.cve_id.toLowerCase()}` : '';
  return sanitizeAsciiSingleLine(
    `panoptes-temp-${provider}-${slug}-${routeSuffix}${cveSuffix}`,
    200
  );
}

function wrapAwsWithScope(
  coreStatement: Record<string, unknown>,
  context: WafExtractedContext
): Record<string, unknown> {
  const clauses: Record<string, unknown>[] = [];
  if (context.hostname) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.hostname),
        FieldToMatch: { SingleHeader: { Name: 'host' } },
        TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
        PositionalConstraint: 'EXACTLY',
      },
    });
  }
  if (context.http_method) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.http_method),
        FieldToMatch: { Method: {} },
        TextTransformations: [{ Priority: 0, Type: 'NONE' }],
        PositionalConstraint: 'EXACTLY',
      },
    });
  }
  if (context.route_path) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.route_path),
        FieldToMatch: { UriPath: {} },
        TextTransformations: [{ Priority: 0, Type: 'URL_DECODE' }],
        PositionalConstraint: 'STARTS_WITH',
      },
    });
  }
  if (clauses.length === 0) return coreStatement;
  clauses.push(coreStatement);
  return {
    AndStatement: {
      Statements: clauses,
    },
  };
}

function buildWirefilterScopePrefix(context: WafExtractedContext): string[] {
  const parts: string[] = [];
  if (context.hostname) {
    parts.push(`http.host eq "${escapeWirefilterString(context.hostname)}"`);
  }
  if (context.http_method) {
    parts.push(`http.request.method eq "${escapeWirefilterString(context.http_method)}"`);
  }
  if (context.route_path) {
    parts.push(
      `starts_with(http.request.uri.path, "${escapeWirefilterString(context.route_path)}")`
    );
  }
  return parts;
}

function buildCelScopePrefix(context: WafExtractedContext): string[] {
  const parts: string[] = [];
  if (context.hostname) {
    parts.push(`request.headers['host'] == '${escapeCloudArmorCelString(context.hostname)}'`);
  }
  if (context.http_method) {
    parts.push(`request.method == '${escapeCloudArmorCelString(context.http_method)}'`);
  }
  if (context.route_path) {
    parts.push(`request.path.startsWith('${escapeCloudArmorCelString(context.route_path)}')`);
  }
  return parts;
}

function buildAttackSignatureSpec(
  attackClass: WafAttackClass,
  context: WafExtractedContext
): AttackSignatureSpec {
  const param = context.parameter_name;
  const header = context.header_name;
  const paramSafeRegex = param ? escapeModSecurityRegex(param) : null;
  const paramWire = param ? escapeWirefilterString(param) : null;

  switch (attackClass) {
    case 'sql_injection': {
      const sqliRegex =
        "(?:union\\s+all\\s+select|union\\s+select|select\\s+.{1,40}\\s+from|sleep\\s*\\(|benchmark\\s*\\(|pg_sleep\\s*\\(|waitfor\\s+delay|or\\s+1=1|'\\s*or\\s*'1'='1)";
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(sqliRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(sqliRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(sqliRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(sqliRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('sqli-v33-stable')`,
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}`
          : 'ARGS|ARGS_NAMES|REQUEST_BODY',
        modsecOperator: `@rx ${sqliRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription: 'Block common SQL injection query signatures',
        nginxRegexPattern:
          '(union(\\+|%20)+select|pg_sleep|sleep\\(|waitfor(\\+|%20)+delay|or(\\+|%20)+1=1)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  SqliMatchStatement: {
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
                {
                  SqliMatchStatement: {
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'sqli_match_statement {',
          '  field_to_match {',
          '    query_string {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "HTML_ENTITY_DECODE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cross_site_scripting': {
      const xssRegex =
        '(?:<\\s*script\\b|javascript\\s*:|on(?:error|load|mouseover|focus|click)\\s*=|<\\s*iframe\\b|<\\s*svg\\b[^>]*on\\w+\\s*=)';
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(xssRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(xssRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(xssRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(xssRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('xss-v33-stable')`,
        modsecVariable: param ? `ARGS:${escapeModSecurityLiteral(param)}` : 'ARGS|REQUEST_BODY',
        modsecOperator: `@rx ${xssRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block reflected script and event-handler XSS signatures in query string',
        nginxRegexPattern: '(<script|%3cscript|javascript:|onerror=|onload=|<svg)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  XssMatchStatement: {
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
                {
                  XssMatchStatement: {
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'xss_match_statement {',
          '  field_to_match {',
          '    query_string {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "HTML_ENTITY_DECODE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'ssrf': {
      const ssrfRegex =
        '(?:169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|metadata\\.goog|fd00:ec2::254|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|\\[::1\\]|10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}|172\\.(?:1[6-9]|2[0-9]|3[0-1])\\.[0-9]{1,3}\\.[0-9]{1,3}|file://|gopher://|dict://)';
      const awsSsrfRegex =
        '(?:169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|file://|gopher://)';
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(ssrfRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(ssrfRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(ssrfRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(ssrfRegex)}")`,
        celCondition: `(request.query.lower().matches('.*(169\\\\.254\\\\.169\\\\.254|metadata\\\\.google\\\\.internal|127\\\\.0\\\\.0\\\\.1|localhost|file://|gopher://).*') || request.path.lower().contains('169.254.169.254'))`,
        modsecVariable: param ? `ARGS:${escapeModSecurityLiteral(param)}` : 'ARGS|REQUEST_BODY',
        modsecOperator: `@rx ${ssrfRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block cloud metadata and private-range SSRF target strings in query arguments',
        nginxRegexPattern:
          '(169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|file://|gopher://)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsSsrfRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsSsrfRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsSsrfRegex)}"`,
          '  field_to_match {',
          '    query_string {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'path_traversal': {
      const travRegex =
        '(?:\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c|/etc/passwd|/etc/shadow|/proc/self/)';
      const awsTravRegex = '(?:\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/proc/self)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(travRegex)}" or lower(http.request.uri.query) matches "${escapeWirefilterString(travRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('lfi-v33-stable')`,
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}|REQUEST_URI`
          : 'REQUEST_URI|ARGS',
        modsecOperator: `@rx ${travRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block directory traversal dot-dot and local file inclusion probes',
        nginxRegexPattern: '(\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/proc/self)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsTravRegex,
                    FieldToMatch: { UriPath: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsTravRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsTravRegex)}"`,
          '  field_to_match {',
          '    uri_path {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'command_injection_rce': {
      const rceRegex =
        '(?:\\$\\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http):|class\\.module\\.classloader|\\$\\(|`[^`]{1,80}`|;\\s*(?:cat|id|whoami|uname|curl|wget|sh|bash|nc|python|perl)\\b|\\|\\s*(?:sh|bash|id|whoami|cat)\\b|\\{\\{.*\\}\\})';
      const awsRceRegex =
        '(?:\\$\\{jndi:|class\\.module\\.classloader|;\\s*(?:cat|id|whoami|curl|wget|sh|bash)\\b)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(rceRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(rceRegex)}" or lower(http.user_agent) contains "${escapeWirefilterString('${jndi:')}")`,
        celCondition: `(evaluatePreconfiguredWaf('rce-v33-stable') || request.headers['user-agent'].lower().contains('\${jndi:'))`,
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}|REQUEST_HEADERS`
          : 'ARGS|REQUEST_BODY|REQUEST_HEADERS',
        modsecOperator: `@rx ${rceRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block shell command injection, JNDI, and expression RCE indicators',
        nginxRegexPattern:
          '(\\$\\{jndi:|class\\.module\\.classloader|\\$\\(|;(\\+|%20)*(sh|bash|cat|id|whoami|curl|wget))',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsRceRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsRceRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsRceRegex)}"`,
          '  field_to_match {',
          '    query_string {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'xxe_xml_injection': {
      const xxeRegex =
        '<!(?:doctype|entity)\\b[^>]*(?:system|public|file://|http://|https://|expect://|php://)?';
      const awsXxeRegex = '<!(?:doctype|entity)\\b';
      return {
        wirefilterCondition: `(lower(http.request.body.raw) matches "${escapeWirefilterString(xxeRegex)}" or lower(http.request.body.raw) contains "<!entity")`,
        celCondition: `(evaluatePreconfiguredWaf('rce-v33-stable') || (has(request.headers['content-type']) && request.headers['content-type'].lower().contains('xml') && request.query.lower().matches('.*<!(doctype|entity).*')))`,
        modsecVariable: 'REQUEST_BODY',
        modsecOperator: `@rx ${xxeRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Restrict unexpected XML content types on non-XML routes or guard XML parser endpoints',
        nginxRegexPattern: '(application/xml|text/xml)',
        nginxTargetVar: '$http_header',
        nginxHeaderVar: 'content_type',
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsXxeRegex,
              FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
              TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsXxeRegex)}"`,
          '  field_to_match {',
          '    body {',
          '      oversize_handling = "CONTINUE"',
          '    }',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'auth_bypass_missing_auth': {
      const spoofHeader = header ?? 'x-original-url';
      const wireHeader = escapeWirefilterString(spoofHeader);
      const celHeader = escapeCloudArmorCelString(spoofHeader);
      const nginxHeaderKey = escapeNginxLiteral(spoofHeader).replaceAll('-', '_').toLowerCase();
      return {
        wirefilterCondition:
          spoofHeader === 'x-original-url' || spoofHeader === 'x-rewrite-url'
            ? `(len(http.request.headers["x-original-url"]) > 0 or len(http.request.headers["x-rewrite-url"]) > 0 or (len(http.request.headers["authorization"]) eq 0 and len(http.request.headers["cookie"]) eq 0))`
            : `(len(http.request.headers["${wireHeader}"]) > 0 or (len(http.request.headers["authorization"]) eq 0 and len(http.request.headers["cookie"]) eq 0))`,
        celCondition: `(request.headers['${celHeader}'] != '' || (!has(request.headers['authorization']) && !has(request.headers['cookie'])))`,
        modsecVariable: `REQUEST_HEADERS:${escapeModSecurityLiteral(spoofHeader)}|REQUEST_HEADERS:x-rewrite-url`,
        modsecOperator: '@rx .+',
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription: `Block spoofed proxy rewrite header (${spoofHeader}) on edge ingress`,
        nginxRegexPattern: '.+',
        nginxTargetVar: '$http_header',
        nginxHeaderVar: nginxHeaderKey || 'x_original_url',
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: escapeAwsWafJsonString(spoofHeader) } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: 'x-rewrite-url' } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'size_constraint_statement {',
          '  comparison_operator = "GT"',
          '  size                = 0',
          '  field_to_match {',
          '    single_header {',
          `      name = "${escapeHclString(spoofHeader)}"`,
          '    }',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "NONE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'credential_stuffing_rate_abuse': {
      const targetRoute = context.route_path ?? '/login';
      const wireRoute = escapeWirefilterString(targetRoute);
      const celRoute = escapeCloudArmorCelString(targetRoute);
      const rateScopeStatement: Record<string, unknown> = context.hostname
        ? {
            AndStatement: {
              Statements: [
                {
                  ByteMatchStatement: {
                    SearchString: escapeAwsWafJsonString(context.hostname),
                    FieldToMatch: { SingleHeader: { Name: 'host' } },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                    PositionalConstraint: 'EXACTLY',
                  },
                },
                {
                  ByteMatchStatement: {
                    SearchString: escapeAwsWafJsonString(targetRoute),
                    FieldToMatch: { UriPath: {} },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                    PositionalConstraint: 'STARTS_WITH',
                  },
                },
              ],
            },
          }
        : {
            ByteMatchStatement: {
              SearchString: escapeAwsWafJsonString(targetRoute),
              FieldToMatch: { UriPath: {} },
              TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
              PositionalConstraint: 'STARTS_WITH',
            },
          };
      return {
        wirefilterCondition: context.route_path
          ? context.http_method
            ? `starts_with(http.request.uri.path, "${wireRoute}")`
            : `http.request.method in {"POST" "PUT" "GET"}`
          : `(starts_with(http.request.uri.path, "${wireRoute}") or starts_with(http.request.uri.path, "/auth/") or starts_with(http.request.uri.path, "/api/auth/"))`,
        celCondition: `request.path.startsWith('${celRoute}')`,
        modsecVariable: 'REQUEST_URI',
        modsecOperator: `@beginsWith ${escapeModSecurityLiteral(targetRoute)}`,
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription:
          'Apply bounded edge rate limiting against credential stuffing and brute-force bursts',
        nginxRegexPattern: escapeNginxRegex(targetRoute),
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: {
          RateBasedStatement: {
            Limit: 100,
            EvaluationWindowSec: 300,
            AggregateKeyType: 'IP',
            ScopeDownStatement: rateScopeStatement,
          },
        },
        awsTerraformCoreLines: [
          'rate_based_statement {',
          '  limit              = 100',
          '  aggregate_key_type = "IP"',
          '  scope_down_statement {',
          '    byte_match_statement {',
          `      search_string         = "${escapeHclString(targetRoute)}"`,
          '      positional_constraint = "STARTS_WITH"',
          '      field_to_match {',
          '        uri_path {}',
          '      }',
          '      text_transformation {',
          '        priority = 0',
          '        type     = "LOWERCASE"',
          '      }',
          '    }',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'managed_challenge',
        awsEnforceAction: 'Challenge',
        isRateLimit: true,
      };
    }

    case 'open_redirect': {
      const targetParam = param ?? 'redirect';
      const wireParam = escapeWirefilterString(targetParam.toLowerCase());
      const celParamRegex = escapeCloudArmorCelString(
        escapeRegexLiteral(targetParam.toLowerCase())
      );
      const redirRegex = `(?:^|&)(?:${paramSafeRegex ?? 'redirect|next|return_to|url|callback'})=(?:https?%3a%2f%2f|https?://|%2f%2f|//|\\\\)`;
      const awsRedirRegex = `(?:^|&)(?:${escapeAwsWafJsonString(escapeRegexLiteral(targetParam.toLowerCase()))}|redirect|next|return_to|url)=(?:https?:|//)`;
      return {
        wirefilterCondition: `(lower(http.request.uri.query) contains "${wireParam}=" and lower(http.request.uri.query) matches "${escapeWirefilterString(redirRegex)}")`,
        celCondition: `request.query.lower().matches('.*(${celParamRegex}|redirect|next|return_to|url)=(https?://|https?%3a%2f%2f|//|%2f%2f).*')`,
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}`
          : 'ARGS:redirect|ARGS:next|ARGS:return_to|ARGS:url|ARGS:callback',
        modsecOperator: '@rx ^(?:https?:|//|\\\\\\\\)',
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block external-scheme open redirect values in redirect query parameters',
        nginxRegexPattern: `(^|&)(${escapeNginxRegex(targetParam)}|redirect|next|return_to|url)=(https?:|https?%3a|//|%2f%2f)`,
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsRedirRegex,
              FieldToMatch: { QueryString: {} },
              TextTransformations: [
                { Priority: 0, Type: 'URL_DECODE' },
                { Priority: 1, Type: 'LOWERCASE' },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsRedirRegex)}"`,
          '  field_to_match {',
          '    query_string {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'graphql_abuse': {
      const gqlRegex = '(?:__schema|__type\\b|introspectionquery)';
      return {
        wirefilterCondition: `(lower(http.request.body.raw) matches "${escapeWirefilterString(gqlRegex)}" or lower(http.request.uri.query) matches "${escapeWirefilterString(gqlRegex)}" or http.request.body.size > 32768)`,
        celCondition: `request.path.lower().contains('graphql') && (request.query.lower().contains('__schema') || request.query.lower().contains('introspectionquery'))`,
        modsecVariable: 'REQUEST_BODY|ARGS',
        modsecOperator: `@rx ${gqlRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block GraphQL introspection queries in query string and cap request body size',
        nginxRegexPattern: '(__schema|__type|introspectionquery)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: gqlRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: gqlRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(gqlRegex)}"`,
          '  field_to_match {',
          '    body {',
          '      oversize_handling = "CONTINUE"',
          '    }',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'sensitive_endpoint_exposure': {
      const sensRegex =
        '(?:^/\\.env(?:\\.|$)|^/\\.git(?:/|$)|^/actuator(?:/|$)|^/swagger(?:/|$|\\.)|^/api-docs(?:/|$)|^/debug(?:/|$)|^/metrics(?:/|$)|^/pprof(?:/|$)|^/phpinfo|\\.(?:bak|sql|dump|old|orig|swp|tar\\.gz)$)';
      const awsSensRegex =
        '^/(?:\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)|\\.(?:bak|sql|dump|old|tar\\.gz)$';
      return {
        wirefilterCondition: context.route_path
          ? `(lower(http.request.uri.path) eq "${escapeWirefilterString(context.route_path.toLowerCase())}" or starts_with(lower(http.request.uri.path), "${escapeWirefilterString(context.route_path.toLowerCase())}"))`
          : `lower(http.request.uri.path) matches "${escapeWirefilterString(sensRegex)}"`,
        celCondition: context.route_path
          ? `request.path.lower().startsWith('${escapeCloudArmorCelString(context.route_path.toLowerCase())}')`
          : `request.path.lower().matches('^/(\\\\.env|\\\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo).*|.*\\\\.(bak|sql|dump|old|tar\\\\.gz)$')`,
        modsecVariable: 'REQUEST_URI',
        modsecOperator: context.route_path
          ? `@beginsWith ${escapeModSecurityLiteral(context.route_path.toLowerCase())}`
          : `@rx ${sensRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:normalisePath,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription:
          'Block public edge access to sensitive operational or backup endpoints',
        nginxRegexPattern: context.route_path
          ? `^${escapeNginxRegex(context.route_path)}`
          : '^/(\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)|\\.(bak|sql|dump|old|tar\\.gz)$',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          context.route_path
            ? {
                ByteMatchStatement: {
                  SearchString: escapeAwsWafJsonString(context.route_path.toLowerCase()),
                  FieldToMatch: { UriPath: {} },
                  TextTransformations: [
                    { Priority: 0, Type: 'URL_DECODE' },
                    { Priority: 1, Type: 'LOWERCASE' },
                  ],
                  PositionalConstraint: 'STARTS_WITH',
                },
              }
            : {
                RegexMatchStatement: {
                  RegexString: awsSensRegex,
                  FieldToMatch: { UriPath: {} },
                  TextTransformations: [
                    { Priority: 0, Type: 'URL_DECODE' },
                    { Priority: 1, Type: 'LOWERCASE' },
                  ],
                },
              },
          context
        ),
        awsTerraformCoreLines: context.route_path
          ? [
              'byte_match_statement {',
              `  search_string         = "${escapeHclString(context.route_path.toLowerCase())}"`,
              '  positional_constraint = "STARTS_WITH"',
              '  field_to_match {',
              '    uri_path {}',
              '  }',
              '  text_transformation {',
              '    priority = 0',
              '    type     = "URL_DECODE"',
              '  }',
              '  text_transformation {',
              '    priority = 1',
              '    type     = "LOWERCASE"',
              '  }',
              '}',
            ]
          : [
              'regex_match_statement {',
              `  regex_string = "${escapeHclString(awsSensRegex)}"`,
              '  field_to_match {',
              '    uri_path {}',
              '  }',
              '  text_transformation {',
              '    priority = 0',
              '    type     = "URL_DECODE"',
              '  }',
              '  text_transformation {',
              '    priority = 1',
              '    type     = "LOWERCASE"',
              '  }',
              '}',
            ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'deserialization_prototype_pollution': {
      const deserRegex =
        '(?:__proto__|constructor\\s*\\[?\\s*["\']?prototype|prototype\\s*\\[|ro0ab|aced0005|o:[0-9]+:"[a-z0-9_\\\\]+":)';
      const modsecDeserRegex = deserRegex.replaceAll('"', '\\x22');
      const awsDeserRegex = '(?:__proto__|constructor\\.?prototype|ro0ab|aced0005)';
      return {
        wirefilterCondition: `(lower(http.request.uri.query) matches "${escapeWirefilterString(deserRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(deserRegex)}")`,
        celCondition: `(request.query.lower().contains('__proto__') || request.query.lower().contains('constructor.prototype') || request.path.lower().contains('__proto__'))`,
        modsecVariable: 'ARGS|ARGS_NAMES|REQUEST_BODY',
        modsecOperator: `@rx ${modsecDeserRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block prototype pollution and unsafe serialized payload markers',
        nginxRegexPattern:
          '(__proto__|constructor\\.prototype|constructor%5bprototype|rO0AB|aced0005)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsDeserRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsDeserRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsDeserRegex)}"`,
          '  field_to_match {',
          '    body {',
          '      oversize_handling = "CONTINUE"',
          '    }',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'crlf_header_smuggling': {
      const crlfRegex = '(?:%0d%0a|%0a%0d|%0d|%0a)';
      const awsCrlfRegex = '(?:%0d|%0a)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(crlfRegex)}" or (len(http.request.headers["transfer-encoding"]) > 0 and len(http.request.headers["content-length"]) > 0))`,
        celCondition: `(request.path.lower().contains('%0d') || request.path.lower().contains('%0a') || (has(request.headers['transfer-encoding']) && has(request.headers['content-length'])))`,
        modsecVariable: 'REQUEST_URI|REQUEST_HEADERS',
        modsecOperator: '@rx (?:%0d|%0a|\\r|\\n)',
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription: 'Block CRLF header injection sequences in request URI',
        nginxRegexPattern: '(%0d|%0a|%0D|%0A)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsCrlfRegex,
                    FieldToMatch: { UriPath: {} },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                  },
                },
                {
                  AndStatement: {
                    Statements: [
                      {
                        SizeConstraintStatement: {
                          FieldToMatch: { SingleHeader: { Name: 'transfer-encoding' } },
                          ComparisonOperator: 'GT',
                          Size: 0,
                          TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                        },
                      },
                      {
                        SizeConstraintStatement: {
                          FieldToMatch: { SingleHeader: { Name: 'content-length' } },
                          ComparisonOperator: 'GT',
                          Size: 0,
                          TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                        },
                      },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsCrlfRegex)}"`,
          '  field_to_match {',
          '    uri_path {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cors_csrf_guard': {
      const expectedOrigin = context.hostname
        ? `https://${context.hostname}`
        : 'https://app.example.com';
      const wireOrigin = escapeWirefilterString(expectedOrigin);
      const celOrigin = escapeCloudArmorCelString(expectedOrigin);
      return {
        wirefilterCondition: `(http.request.method in {"POST" "PUT" "PATCH" "DELETE"} and len(http.request.headers["origin"]) > 0 and not any(http.request.headers["origin"][*] eq "${wireOrigin}"))`,
        celCondition: `(request.method in ['POST', 'PUT', 'PATCH', 'DELETE'] && has(request.headers['origin']) && request.headers['origin'] != '${celOrigin}')`,
        modsecVariable: 'REQUEST_HEADERS:Origin',
        modsecOperator: `!@streq ${escapeModSecurityLiteral(expectedOrigin)}`,
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        modsecPreChain: {
          variable: 'REQUEST_METHOD',
          operator: '@rx ^(?:POST|PUT|PATCH|DELETE)$',
          transforms: 't:none',
        },
        nginxConditionDescription: `Guard mutating requests from untrusted Origin headers (allowlist: ${expectedOrigin})`,
        nginxRegexPattern: `^${escapeNginxRegex(expectedOrigin)}$`,
        nginxTargetVar: '$http_header',
        nginxHeaderVar: 'origin',
        awsStatement: wrapAwsWithScope(
          {
            AndStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: '^(?:POST|PUT|PATCH|DELETE)$',
                    FieldToMatch: { Method: {} },
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: 'origin' } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  NotStatement: {
                    Statement: {
                      ByteMatchStatement: {
                        SearchString: escapeAwsWafJsonString(expectedOrigin),
                        FieldToMatch: { SingleHeader: { Name: 'origin' } },
                        TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                        PositionalConstraint: 'EXACTLY',
                      },
                    },
                  },
                },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'and_statement {',
          '  statement {',
          '    regex_match_statement {',
          '      regex_string = "^(?:POST|PUT|PATCH|DELETE)$"',
          '      field_to_match {',
          '        method {}',
          '      }',
          '      text_transformation {',
          '        priority = 0',
          '        type     = "NONE"',
          '      }',
          '    }',
          '  }',
          '  statement {',
          '    not_statement {',
          '      statement {',
          '        byte_match_statement {',
          `          search_string         = "${escapeHclString(expectedOrigin)}"`,
          '          positional_constraint = "EXACTLY"',
          '          field_to_match {',
          '            single_header {',
          '              name = "origin"',
          '            }',
          '          }',
          '          text_transformation {',
          '            priority = 0',
          '            type     = "LOWERCASE"',
          '          }',
          '        }',
          '      }',
          '    }',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cve_http_virtual_patch': {
      const knownCve = context.cve_id ? KNOWN_HTTP_CVES[context.cve_id] : undefined;
      const targetHeader = header ?? knownCve?.header ?? null;
      const targetContentType = context.content_type;

      if (targetHeader) {
        const wireHeader = escapeWirefilterString(targetHeader);
        const celHeader = escapeCloudArmorCelString(targetHeader);
        const nginxHeaderKey = escapeNginxLiteral(targetHeader).replaceAll('-', '_').toLowerCase();
        return {
          wirefilterCondition: `len(http.request.headers["${wireHeader}"]) > 0`,
          celCondition: `has(request.headers['${celHeader}']) && request.headers['${celHeader}'] != ''`,
          modsecVariable: `REQUEST_HEADERS:${escapeModSecurityLiteral(targetHeader)}`,
          modsecOperator: '@rx .+',
          modsecTransforms: 't:none,t:lowercase',
          modsecPhase: 1,
          nginxConditionDescription: `Block exploit-triggering HTTP header '${targetHeader}' for ${context.cve_id ?? 'HTTP CVE'}`,
          nginxRegexPattern: '.+',
          nginxTargetVar: '$http_header',
          nginxHeaderVar: nginxHeaderKey || 'x_middleware_subrequest',
          awsStatement: wrapAwsWithScope(
            {
              SizeConstraintStatement: {
                FieldToMatch: { SingleHeader: { Name: escapeAwsWafJsonString(targetHeader) } },
                ComparisonOperator: 'GT',
                Size: 0,
                TextTransformations: [{ Priority: 0, Type: 'NONE' }],
              },
            },
            context
          ),
          awsTerraformCoreLines: [
            'size_constraint_statement {',
            '  comparison_operator = "GT"',
            '  size                = 0',
            '  field_to_match {',
            '    single_header {',
            `      name = "${escapeHclString(targetHeader)}"`,
            '    }',
            '  }',
            '  text_transformation {',
            '    priority = 0',
            '    type     = "NONE"',
            '  }',
            '}',
          ],
          cloudflareEnforceAction: 'block',
          awsEnforceAction: 'Block',
          isRateLimit: false,
        };
      }

      if (targetContentType) {
        const wireCt = escapeWirefilterString(targetContentType);
        const celCt = escapeCloudArmorCelString(targetContentType);
        return {
          wirefilterCondition: `lower(http.request.headers["content-type"][0]) contains "${wireCt}"`,
          celCondition: `has(request.headers['content-type']) && request.headers['content-type'].lower().contains('${celCt}')`,
          modsecVariable: 'REQUEST_HEADERS:Content-Type',
          modsecOperator: `@contains ${escapeModSecurityLiteral(targetContentType)}`,
          modsecTransforms: 't:none,t:lowercase',
          modsecPhase: 1,
          nginxConditionDescription: `Guard vulnerable Content-Type '${targetContentType}' for ${context.cve_id ?? 'HTTP CVE'}`,
          nginxRegexPattern: escapeNginxRegex(targetContentType),
          nginxTargetVar: '$http_header',
          nginxHeaderVar: 'content_type',
          awsStatement: wrapAwsWithScope(
            {
              ByteMatchStatement: {
                SearchString: escapeAwsWafJsonString(targetContentType),
                FieldToMatch: { SingleHeader: { Name: 'content-type' } },
                TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                PositionalConstraint: 'CONTAINS',
              },
            },
            context
          ),
          awsTerraformCoreLines: [
            'byte_match_statement {',
            `  search_string         = "${escapeHclString(targetContentType)}"`,
            '  positional_constraint = "CONTAINS"',
            '  field_to_match {',
            '    single_header {',
            '      name = "content-type"',
            '    }',
            '  }',
            '  text_transformation {',
            '    priority = 0',
            '    type     = "LOWERCASE"',
            '  }',
            '}',
          ],
          cloudflareEnforceAction: 'block',
          awsEnforceAction: 'Block',
          isRateLimit: false,
        };
      }

      // Generic HTTP framework CVE virtual patch (e.g. traversal / abnormal method / CGI soft-hyphen).
      const cveRegex =
        '(?:%ad|\\.\\./|%2e%2e|x-middleware-subrequest|class\\.module\\.classloader)';
      const awsCveRegex = '(?:%ad|\\.\\./|%2e%2e)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(cveRegex)}" or len(http.request.headers["x-middleware-subrequest"]) > 0)`,
        celCondition: `(evaluatePreconfiguredWaf('cve-canary') || request.path.lower().contains('%2e%2e') || has(request.headers['x-middleware-subrequest']))`,
        modsecVariable: 'REQUEST_URI|ARGS|REQUEST_HEADERS_NAMES',
        modsecOperator: `@rx ${cveRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription: `Temporary virtual-patch signature for ${context.cve_id ?? 'web framework CVE'}`,
        nginxRegexPattern: '(%ad|\\.\\./|%2e%2e)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsCveRegex,
              FieldToMatch: { UriPath: {} },
              TextTransformations: [
                { Priority: 0, Type: 'URL_DECODE' },
                { Priority: 1, Type: 'LOWERCASE' },
              ],
            },
          },
          context
        ),
        awsTerraformCoreLines: [
          'regex_match_statement {',
          `  regex_string = "${escapeHclString(awsCveRegex)}"`,
          '  field_to_match {',
          '    uri_path {}',
          '  }',
          '  text_transformation {',
          '    priority = 0',
          '    type     = "URL_DECODE"',
          '  }',
          '  text_transformation {',
          '    priority = 1',
          '    type     = "LOWERCASE"',
          '  }',
          '}',
        ],
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }
  }
}

function buildRolloutSteps(auditAction: string, enforceAction: string, ttlDays: number): string[] {
  return [
    'Confirm target route, hostname, and method scope against staging or production access logs before rollout.',
    `Deploy this temporary rule in audit-first mode (${auditAction}) and pair it with the tracked Remediation Follow-Up in Panoptes.`,
    'Observe audit logs and false-positive telemetry for 24 to 72 hours (at least one full business and CI cycle).',
    `Switch to enforce mode (${enforceAction}) only after verifying legitimate traffic is unaffected, with a bounded TTL of at most ${ttlDays} days.`,
    'Retire and remove the temporary edge rule after the root-cause fix is deployed and verified absent by Panoptes.',
  ];
}

function buildCloudflareRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('cloudflare', attackClass, context);
  const scopePrefix = buildWirefilterScopePrefix(context);
  const coreExpr =
    scopePrefix.length > 0
      ? `(${scopePrefix.join(' and ')} and ${spec.wirefilterCondition})`
      : spec.wirefilterCondition;
  const auditAction = 'log';
  const enforceAction = spec.cloudflareEnforceAction;
  const hclName = escapeHclString(ruleName);
  const hclExpr = escapeHclString(coreExpr);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label} (${targetScope})`
  );
  const phase = spec.isRateLimit ? 'http_ratelimit' : 'http_request_firewall_custom';
  const rateLimitBlock = spec.isRateLimit
    ? [
        '    ratelimit {',
        '      characteristics     = ["ip.src"]',
        '      period              = 60',
        '      requests_per_period = 20',
        '      mitigation_timeout  = 600',
        '    }',
      ].join('\n')
    : '';

  const terraformSnippet = [
    `resource "cloudflare_ruleset" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    '  zone_id     = var.cloudflare_zone_id',
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '  kind        = "zone"',
    `  phase       = "${phase}"`,
    '',
    '  rules {',
    `    action      = "${auditAction}" # Audit-first staging; change to "${enforceAction}" after 24-72h review`,
    `    expression  = "${hclExpr}"`,
    `    description = "${hclDesc}"`,
    '    enabled     = true',
    ...(rateLimitBlock ? [rateLimitBlock] : []),
    '  }',
    '}',
  ].join('\n');

  return {
    provider: 'cloudflare',
    provider_label: 'Cloudflare Ruleset Engine',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: coreExpr,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: coreExpr,
    enforce_expression: coreExpr,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Revert the Cloudflare Ruleset rule action from enforce back to "log" or set enabled = false in Terraform/Dashboard immediately.',
    recommended_ttl_days: ttlDays,
  };
}

function buildAwsWafRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('aws_waf', attackClass, context);
  const metricName = ruleName.replace(/[^A-Za-z0-9]/g, '').slice(0, 64) || 'PanoptesTempMitigation';

  const auditRuleObj = {
    Name: ruleName,
    Priority: 10,
    Statement: spec.awsStatement,
    Action: { Count: {} },
    VisibilityConfig: {
      SampledRequestsEnabled: true,
      CloudWatchMetricsEnabled: true,
      MetricName: metricName,
    },
  };

  const enforceActionObj =
    spec.awsEnforceAction === 'Challenge' ? { Challenge: {} } : { Block: {} };
  const enforceRuleObj = {
    ...auditRuleObj,
    Action: enforceActionObj,
  };

  const auditJson = JSON.stringify(auditRuleObj, null, 2);
  const enforceJson = JSON.stringify(enforceRuleObj, null, 2);
  const hclName = escapeHclString(ruleName);
  const hclMetric = escapeHclString(metricName);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label}`
  );
  const hclEnforceBlock = spec.awsEnforceAction === 'Challenge' ? 'challenge {}' : 'block {}';
  const indent = (lines: readonly string[], spaces: number): string[] =>
    lines.map((line) => `${' '.repeat(spaces)}${line}`);

  const statementLines: string[] =
    !spec.isRateLimit &&
    context.route_path !== null &&
    attackClass !== 'sensitive_endpoint_exposure'
      ? [
          '      and_statement {',
          '        statement {',
          '          byte_match_statement {',
          `            search_string         = "${escapeHclString(context.route_path)}"`,
          '            positional_constraint = "STARTS_WITH"',
          '            field_to_match {',
          '              uri_path {}',
          '            }',
          '            text_transformation {',
          '              priority = 0',
          '              type     = "URL_DECODE"',
          '            }',
          '          }',
          '        }',
          '        statement {',
          ...indent(spec.awsTerraformCoreLines, 10),
          '        }',
          '      }',
        ]
      : indent(spec.awsTerraformCoreLines, 6);

  const terraformSnippet = [
    `resource "aws_wafv2_web_acl" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '  scope       = "REGIONAL"',
    '',
    '  default_action {',
    '    allow {}',
    '  }',
    '',
    '  rule {',
    `    name     = "${hclName}"`,
    '    priority = 10',
    '',
    '    action {',
    `      count {} # Audit-first staging; replace with ${hclEnforceBlock} after 24-72h CloudWatch review`,
    '    }',
    '',
    '    statement {',
    ...statementLines,
    '    }',
    '',
    '    visibility_config {',
    '      cloudwatch_metrics_enabled = true',
    `      metric_name                = "${hclMetric}"`,
    '      sampled_requests_enabled   = true',
    '    }',
    '  }',
    '',
    '  visibility_config {',
    '    cloudwatch_metrics_enabled = true',
    `    metric_name                = "${hclMetric}Acl"`,
    '    sampled_requests_enabled   = true',
    '  }',
    '}',
  ].join('\n');

  const auditAction = 'count';
  const enforceAction = spec.awsEnforceAction.toLowerCase();

  return {
    provider: 'aws_waf',
    provider_label: 'AWS WAFv2',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: JSON.stringify(spec.awsStatement, null, 2),
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditJson,
    enforce_expression: enforceJson,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Switch the AWS WAFv2 rule Action back to { "Count": {} } (or remove the rule block from aws_wafv2_web_acl) and apply immediately.',
    recommended_ttl_days: ttlDays,
  };
}

function buildModSecurityRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  findingRuleId: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('modsecurity', attackClass, context);
  const secRuleId = computeModSecurityRuleId(attackClass, findingRuleId, targetScope);
  const msg = escapeModSecurityLiteral(
    `Panoptes temporary mitigation (${attackClass}, TTL ${ttlDays}d)`
  );
  const enforceActionSpec = spec.isRateLimit
    ? 'deny,status:429,log,auditlog'
    : 'deny,status:403,log,auditlog';
  const auditActionSpec = 'log,auditlog,pass';

  const makeRule = (modeActions: string): string => {
    const chainRules: string[] = [];
    if (context.route_path && attackClass !== 'sensitive_endpoint_exposure' && !spec.isRateLimit) {
      const escapedRoute = escapeModSecurityLiteral(context.route_path);
      chainRules.push(`SecRule REQUEST_URI "@beginsWith ${escapedRoute}"`);
    }
    if (spec.modsecPreChain) {
      chainRules.push(`SecRule ${spec.modsecPreChain.variable} "${spec.modsecPreChain.operator}"`);
    }
    if (chainRules.length > 0) {
      const firstTransforms =
        context.route_path && attackClass !== 'sensitive_endpoint_exposure' && !spec.isRateLimit
          ? 't:none,t:urlDecodeUni'
          : (spec.modsecPreChain?.transforms ?? 't:none');
      const lines = [
        `${chainRules[0]} "id:${secRuleId},phase:${spec.modsecPhase},${modeActions},chain,${firstTransforms},tag:'panoptes-temp-mitigation',msg:'${msg}'"`,
      ];
      for (let i = 1; i < chainRules.length; i += 1) {
        lines.push(`  ${chainRules[i]} "chain,${spec.modsecPreChain?.transforms ?? 't:none'}"`);
      }
      lines.push(
        `  SecRule ${spec.modsecVariable} "${spec.modsecOperator}" "${spec.modsecTransforms}"`
      );
      return lines.join('\n');
    }
    return `SecRule ${spec.modsecVariable} "${spec.modsecOperator}" "id:${secRuleId},phase:${spec.modsecPhase},${modeActions},${spec.modsecTransforms},tag:'panoptes-temp-mitigation',msg:'${msg}'"`;
  };

  const auditExpression = makeRule(auditActionSpec);
  const enforceExpression = makeRule(enforceActionSpec);

  return {
    provider: 'modsecurity',
    provider_label: 'ModSecurity / OWASP CRS',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: `${spec.modsecVariable} "${spec.modsecOperator}"`,
    audit_action: auditActionSpec,
    enforce_action: enforceActionSpec,
    audit_expression: auditExpression,
    enforce_expression: enforceExpression,
    terraform_snippet: null,
    modsecurity_rule_id: secRuleId,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditActionSpec, enforceActionSpec, ttlDays),
    rollback_guidance: `Revert ModSecurity rule id:${secRuleId} from deny back to log,auditlog,pass (or comment out the include) and reload the proxy.`,
    recommended_ttl_days: ttlDays,
  };
}

function buildNginxRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('nginx', attackClass, context);
  const slug = ATTACK_CLASS_METADATA[attackClass].shortSlug;
  const routePrefix = context.route_path ? escapeNginxLiteral(context.route_path) : '/';
  const zoneName = `panoptes_temp_${slug.replace(/[^a-z0-9]/g, '_')}`;

  let auditExpr: string;
  let enforceExpr: string;
  let auditAction: string;
  let enforceAction: string;

  if (spec.isRateLimit) {
    auditAction = 'limit_req_dry_run on';
    enforceAction = 'limit_req_status 429';
    auditExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - audit/dry-run mode`,
      `# Define in http {}: limit_req_zone $binary_remote_addr zone=${zoneName}:10m rate=20r/m;`,
      `location ^~ ${routePrefix} {`,
      `  limit_req zone=${zoneName} burst=10 nodelay;`,
      '  limit_req_dry_run on;',
      `  add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
    enforceExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing mode`,
      `# Define in http {}: limit_req_zone $binary_remote_addr zone=${zoneName}:10m rate=20r/m;`,
      `location ^~ ${routePrefix} {`,
      `  limit_req zone=${zoneName} burst=10 nodelay;`,
      '  limit_req_status 429;',
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
  } else if (attackClass === 'sensitive_endpoint_exposure') {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const matcher = context.route_path
      ? `location ^~ ${routePrefix}`
      : `location ~* "${spec.nginxRegexPattern}"`;
    auditExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`,
      `${matcher} {`,
      `  add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
    enforceExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`,
      `${matcher} {`,
      '  return 403;',
      '}',
    ].join('\n');
  } else if (spec.nginxTargetVar === '$http_header' && spec.nginxHeaderVar) {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const nginxVar = `$http_${escapeNginxLiteral(spec.nginxHeaderVar).toLowerCase()}`;
    if (attackClass === 'cors_csrf_guard') {
      auditExpr = [
        `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`,
        `location ^~ ${routePrefix} {`,
        '  set $panoptes_csrf_check "";',
        '  if ($request_method ~* "^(POST|PUT|PATCH|DELETE)$") { set $panoptes_csrf_check "M"; }',
        `  if (${nginxVar} !~* "${spec.nginxRegexPattern}") { set $panoptes_csrf_check "\${panoptes_csrf_check}O"; }`,
        '  if ($panoptes_csrf_check = "MO") {',
        `    add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
        '  }',
        '  proxy_pass http://app_upstream;',
        '}',
      ].join('\n');
      enforceExpr = [
        `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`,
        `location ^~ ${routePrefix} {`,
        '  set $panoptes_csrf_check "";',
        '  if ($request_method ~* "^(POST|PUT|PATCH|DELETE)$") { set $panoptes_csrf_check "M"; }',
        `  if (${nginxVar} !~* "${spec.nginxRegexPattern}") { set $panoptes_csrf_check "\${panoptes_csrf_check}O"; }`,
        '  if ($panoptes_csrf_check = "MO") {',
        '    return 403;',
        '  }',
        '  proxy_pass http://app_upstream;',
        '}',
      ].join('\n');
    } else {
      const condition = `(${nginxVar} ~* "${spec.nginxRegexPattern}")`;
      auditExpr = [
        `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`,
        `location ^~ ${routePrefix} {`,
        `  if ${condition} {`,
        `    add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
        '  }',
        '  proxy_pass http://app_upstream;',
        '}',
      ].join('\n');
      enforceExpr = [
        `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`,
        `location ^~ ${routePrefix} {`,
        `  if ${condition} {`,
        '    return 403;',
        '  }',
        '  proxy_pass http://app_upstream;',
        '}',
      ].join('\n');
    }
  } else {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const targetVar = spec.nginxTargetVar === '$args' ? '$args' : '$request_uri';
    auditExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`,
      `location ^~ ${routePrefix} {`,
      `  if (${targetVar} ~* "${spec.nginxRegexPattern}") {`,
      `    add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      '  }',
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
    enforceExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`,
      `location ^~ ${routePrefix} {`,
      `  if (${targetVar} ~* "${spec.nginxRegexPattern}") {`,
      '    return 403;',
      '  }',
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
  }

  return {
    provider: 'nginx',
    provider_label: 'NGINX Edge / Reverse Proxy',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: `${routePrefix} :: ${spec.nginxConditionDescription}`,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpr,
    enforce_expression: enforceExpr,
    terraform_snippet: null,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Restore the previous NGINX location block (or switch back to audit header / limit_req_dry_run on), validate with `nginx -t`, and reload with `nginx -s reload`.',
    recommended_ttl_days: ttlDays,
  };
}

function buildCloudArmorRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('cloud_armor', attackClass, context);
  const scopePrefix = buildCelScopePrefix(context);
  const celExpr =
    scopePrefix.length > 0
      ? `${scopePrefix.join(' && ')} && (${spec.celCondition})`
      : spec.celCondition;
  const auditAction = 'preview: true';
  const enforceAction = spec.isRateLimit ? 'throttle (429)' : 'deny(403)';
  const yamlAction = spec.isRateLimit ? 'throttle' : 'deny(403)';

  const yamlCel = escapeYamlDoubleQuotedString(celExpr);
  const auditExpr = [
    `# Temporary mitigation (TTL ${ttlDays}d) - preview/audit mode`,
    'priority: 1000',
    `action: "${yamlAction}"`,
    'preview: true',
    'match:',
    '  expr:',
    `    expression: "${yamlCel}"`,
  ].join('\n');

  const enforceExpr = [
    `# Temporary mitigation (TTL ${ttlDays}d) - enforcing mode`,
    'priority: 1000',
    `action: "${yamlAction}"`,
    'preview: false',
    'match:',
    '  expr:',
    `    expression: "${yamlCel}"`,
  ].join('\n');

  const hclName = escapeHclString(ruleName);
  const hclCel = escapeHclString(celExpr);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label}`
  );
  const terraformSnippet = [
    `resource "google_compute_security_policy" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '',
    '  rule {',
    `    action      = "${yamlAction}"`,
    '    priority    = 1000',
    '    preview     = true # Audit-first staging; set preview = false after 24-72h Cloud Logging review',
    `    description = "${hclDesc}"`,
    '    match {',
    '      expr {',
    `        expression = "${hclCel}"`,
    '      }',
    '    }',
    '  }',
    '}',
  ].join('\n');

  return {
    provider: 'cloud_armor',
    provider_label: 'Google Cloud Armor',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: celExpr,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpr,
    enforce_expression: enforceExpr,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Set preview = true on the Google Cloud Armor security policy rule (or delete priority 1000 rule) to stop blocking immediately while keeping logs.',
    recommended_ttl_days: ttlDays,
  };
}

// ---------------------------------------------------------------------------
// Root-Cause Remediation Follow-Up Blueprint Builder
// ---------------------------------------------------------------------------

function buildRecommendedFollowup(
  finding: WafFindingInput,
  severity: Severity,
  applicability: WafApplicabilityAssessment,
  context: WafExtractedContext
): RecommendedFollowupBlueprint {
  const dueDays = recommendedFollowupDueDaysForSeverity(severity);
  const priority = defaultFollowupPriorityForSeverity(severity);
  const cleanTitle = sanitizeAsciiSingleLine(unwrapText(finding.title) || finding.rule_id, 140);
  const locationLabel =
    context.route_path ?? context.source_file ?? finding.asset_key ?? finding.rule_id;
  const cleanLocation = sanitizeAsciiSingleLine(locationLabel, 120);

  if (applicability.waf_applicable && applicability.attack_class) {
    const meta = ATTACK_CLASS_METADATA[applicability.attack_class];
    const cveNote = context.cve_id ? ` (${context.cve_id})` : '';
    const pkgNote = context.package_name ? ` in package '${context.package_name}'` : '';
    return {
      title: sanitizeAsciiSingleLine(
        `Root-cause fix: ${meta.label}${cveNote} on ${cleanLocation}`,
        300
      ),
      remediation_kind: meta.remediationKind,
      root_cause_summary: sanitizeAsciiSingleLine(
        `${meta.rootCauseTemplate} Triggered by ${finding.rule_id}${pkgNote} (${cleanTitle}). A WAF rule is a temporary edge mitigation only and does not fix this defect.`,
        4000
      ),
      fix_plan: sanitizeAsciiSingleLine(
        `${meta.fixPlanTemplate} Target scope: ${cleanLocation}. Track PR/ticket reference and retire the temporary WAF rule after verification.`,
        8000
      ),
      verification_criteria: sanitizeAsciiSingleLine(meta.verificationTemplate, 4000),
      recommended_due_days: dueDays,
      priority,
      waf_cleanup_required: true,
    };
  }

  // Non-WAF-applicable findings still get a concrete, tailored root-cause Remediation Follow-Up blueprint!
  switch (applicability.non_waf_category) {
    case 'leaked_secret':
      return {
        title: sanitizeAsciiSingleLine(`Rotate and revoke exposed secret: ${cleanTitle}`, 300),
        remediation_kind: 'secret_rotation',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Credential or secret material was detected by ${finding.rule_id} (${cleanLocation}). An HTTP WAF cannot protect exposed credentials.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          '1. Immediately revoke and rotate the exposed credential at the issuing provider. 2. Audit provider access logs for unauthorized usage during the exposure window. 3. Remove the secret from source/configuration, move to a secret manager, and scrub Git history if exposed in commits.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm old credential is revoked, new secret is stored outside source control, and Panoptes secret scan (`gitleaks`/`kingfisher`) returns zero active matches.',
          4000
        ),
        recommended_due_days: Math.min(dueDays, 7),
        priority: severity === 'critical' || severity === 'high' ? 'p0_immediate' : priority,
        waf_cleanup_required: false,
      };

    case 'pqc_crypto':
      return {
        title: sanitizeAsciiSingleLine(`Cryptographic / PQC upgrade: ${cleanTitle}`, 300),
        remediation_kind: 'architecture_change',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Weak or non-PQC cryptographic primitive detected by ${finding.rule_id} (${cleanLocation}). Edge WAF rules cannot upgrade key lengths or at-rest/PQC cryptography.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Inventory affected keys and certificates, migrate to NIST PQC / CNSA 2.0 compliant algorithms or strong modern primitives (AES-256-GCM, SHA-256+, ML-KEM/ML-DSA where supported), and plan key rotation.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm cryptographic tests and Panoptes PQC/HNDL scanner report compliant algorithms and key lengths on the affected asset.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'supply_chain_ci':
      return {
        title: sanitizeAsciiSingleLine(`Harden CI/CD or supply-chain control: ${cleanTitle}`, 300),
        remediation_kind: 'config_hardening',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Build-time, CI workflow, or package-install supply-chain risk detected by ${finding.rule_id} (${cleanLocation}). Edge WAF rules do not inspect CI or build pipelines.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Pin GitHub Actions to full 40-character commit SHAs, enforce least-privilege workflow `permissions`, disable untrusted lifecycle/postinstall scripts, and audit lockfile provenance.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm CI workflow lint (`zizmor`/`actionlint`) and lockfile checks pass with zero findings on the updated branch.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'desktop_local_binary':
      return {
        title: sanitizeAsciiSingleLine(
          `Fix desktop/local binary security control: ${cleanTitle}`,
          300
        ),
        remediation_kind: 'code_fix',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Local desktop binary, Electron, or updater security issue detected by ${finding.rule_id} (${cleanLocation}). Server-side WAF rules cannot mitigate workstation-side defects.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Fix the local binary/Electron hardening or updater signature verification flaw, rebuild signed/notarized release artifacts, and ship an updated release.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm signed release manifest verification and Panoptes desktop/static checks pass clean on the shipped build.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'dev_test_dependency':
      return {
        title: sanitizeAsciiSingleLine(
          `Upgrade vulnerable dependency${context.package_name ? ` (${context.package_name})` : ''}: ${cleanTitle}`,
          300
        ),
        remediation_kind: 'dependency_upgrade',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Dependency vulnerability detected by ${finding.rule_id}${context.cve_id ? ` (${context.cve_id})` : ''} on ${cleanLocation}. Not suitable for HTTP WAF virtual patching.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Upgrade the affected package to a fixed version in the workspace manifest and lockfile, remove unused dev/test packages if obsolete, and verify build/test suites pass.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm lockfile/SBOM contains the fixed version and Panoptes dependency scans (`trivy`/`osv-scanner`) report zero matching advisories.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'internal_iam_host_db':
      return {
        title: sanitizeAsciiSingleLine(`Harden IAM, host, or database posture: ${cleanTitle}`, 300),
        remediation_kind: 'config_hardening',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Infrastructure, IAM, host CIS, Kubernetes, or database security finding detected by ${finding.rule_id} (${cleanLocation}). An HTTP WAF cannot enforce internal posture controls.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Apply least-privilege IAM/RBAC, host CIS file permissions, or Postgres RLS and pinned `search_path = pg_catalog` via IaC or forward database migration.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm IaC/posture/database contract tests and Panoptes posture scan pass clean on the target environment.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    default:
      return {
        title: sanitizeAsciiSingleLine(`Remediate finding: ${cleanTitle}`, 300),
        remediation_kind: 'code_fix',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Security finding detected by ${finding.rule_id} (${cleanLocation}) without a safe HTTP WAF mitigation vector. Track and remediate the root cause directly.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Inspect the finding evidence, implement the root-cause code or configuration fix, and add automated regression coverage.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm regression tests pass and a subsequent Panoptes scan verifies the finding is resolved.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

/**
 * Generates deterministic, reviewable, audit-first temporary WAF mitigation rules across
 * 5 native WAF providers (Cloudflare, AWS WAFv2, ModSecurity/CRS, NGINX, Google Cloud Armor)
 * paired with a mandatory root-cause Remediation Follow-Up blueprint.
 *
 * Non-negotiable invariant: WAF rules are ALWAYS classified as `temporary_mitigation`
 * (`is_remediation: false`, `remediation_required: true`) and never fabricated when
 * `waf_applicable` is `false`.
 */
export function suggestWafMitigations(finding: WafFindingInput): WafMitigationSuggestion {
  const severity = normalizeSeverity(finding.severity);
  const recommendedTtlDays = recommendedMitigationTtlDaysForSeverity(severity);
  const maxTtlDays = maxMitigationTtlDaysForSeverity(severity);
  const context = extractWafContext(finding);
  const applicability = assessWafApplicability(finding, context);
  const recommendedFollowup = buildRecommendedFollowup(finding, severity, applicability, context);

  if (
    !applicability.waf_applicable ||
    !applicability.attack_class ||
    !applicability.mitigation_kind
  ) {
    return {
      classification: MITIGATION_CLASSIFICATION,
      is_remediation: false,
      remediation_required: true,
      mitigation_disclaimer: MITIGATION_DISCLAIMER,
      waf_applicable: false,
      applicability_reason: applicability.applicability_reason,
      attack_class: null,
      mitigation_kind: null,
      severity,
      recommended_ttl_days: recommendedTtlDays,
      max_ttl_days: maxTtlDays,
      extracted_context: context,
      rules: [],
      recommended_followup: recommendedFollowup,
    };
  }

  const attackClass = applicability.attack_class;
  const mitigationKind = applicability.mitigation_kind;
  const meta = ATTACK_CLASS_METADATA[attackClass];
  const targetScope = buildTargetScope(context);

  const isUnscoped = context.route_path === null && attackClass !== 'sensitive_endpoint_exposure';
  const fpRisk = isUnscoped
    ? bumpFalsePositiveRisk(meta.baseFalsePositiveRisk)
    : meta.baseFalsePositiveRisk;
  const fpNotes = [
    ...meta.falsePositiveNotes,
    ...(isUnscoped
      ? [
          'No concrete HTTP route was extracted from finding evidence; rule is path-generic and should be narrowed to the affected route before enforcement.',
        ]
      : []),
    ...context.caveats,
  ];
  const coverageGaps = [
    ...meta.coverageGaps,
    'Temporary edge mitigation only: does not fix the underlying vulnerability, does not close the finding, and must be retired once root-cause remediation is verified.',
  ];

  const sigSpec = buildAttackSignatureSpec(attackClass, context);

  const rules: WafProviderRule[] = [
    buildCloudflareRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildAwsWafRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildModSecurityRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      finding.rule_id,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildNginxRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildCloudArmorRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
  ];

  // Sanity guarantee: all 5 native providers are emitted in canonical order.
  if (rules.length !== NATIVE_WAF_PROVIDERS.length) {
    throw new Error('Expected all 5 native WAF provider outputs.');
  }

  return {
    classification: MITIGATION_CLASSIFICATION,
    is_remediation: false,
    remediation_required: true,
    mitigation_disclaimer: MITIGATION_DISCLAIMER,
    waf_applicable: true,
    applicability_reason: applicability.applicability_reason,
    attack_class: attackClass,
    mitigation_kind: mitigationKind,
    severity,
    recommended_ttl_days: recommendedTtlDays,
    max_ttl_days: maxTtlDays,
    extracted_context: context,
    rules,
    recommended_followup: recommendedFollowup,
  };
}
