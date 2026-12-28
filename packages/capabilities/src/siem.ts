// High-Volume Partitioned SIEM capabilities: multi-format ingest (OCSF, CEF, Syslog,
// Cloud Audit, WAF/HTTP, K8s Audit), atomic hourly rollups, partition-pruned search,
// IOC management, declarative Sigma-style zero-regex correlation rules, and cross-layer
// attack-story correlation fusing SIEM, eBPF EDR, Behavioral ML, and open findings.

import {
  BUILTIN_SIEM_RULES,
  PanoptesError,
  SEVERITIES,
  SIEM_IOC_TYPES,
  SIEM_OUTCOMES,
  SIEM_SOURCE_TYPES,
  compileSiemRule,
  correlateCrossLayerAttackStory,
  evaluateSiemRules,
  matchSiemIocs,
  normalizeIpAddress,
  parseCidr,
  parseSiemBatch,
  siemCorrelationRuleFromRow,
  siemCorrelationRuleRecordSchema,
  siemEventFromRow,
  siemEventRecordSchema,
  siemIocFromRow,
  siemIocRecordSchema,
  siemRuleDefinitionSchema,
  stripControlChars,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type BehavioralInsightSignal,
  type CompiledSiemRule,
  type CrossLayerAttackStory,
  type EdrDetection,
  type NormalizedSiemEvent,
  type RuntimeCorrelatableFinding,
  type Severity,
  type SiemCorrelationRule,
  type SiemIocEntry,
  type SiemIocType,
  type SiemOutcome,
  type SiemParserFormat,
  type SiemSourceType,
  type SiemWafAction,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Capability, defineCapability, storedTextSchema } from './define.js';

export const SIEM_INGEST_BATCH_MAX = 10_000;
const SIEM_INSERT_CHUNK_SIZE = 400;
const DEFAULT_SEARCH_WINDOW_MS = 24 * 3_600_000;
const RULE_KEY_PATTERN = /^[a-z][a-z0-9_:-]{1,99}$/;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const JA3_HEX_PATTERN = /^[0-9a-f]{32}$/;

const BUILTIN_RULE_MAP = new Map<string, SiemCorrelationRule>(
  BUILTIN_SIEM_RULES.map((rule) => [rule.rule_key, rule])
);

function hasAsciiControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function dbSingleLineTextSchema(min: number, max: number) {
  return storedTextSchema(min, max).refine(
    (value) => value.trim().length >= min && !hasAsciiControlChars(value),
    `Expected ${min}..${max} non-blank characters without control characters.`
  );
}

function parseIsoTimestamp(raw: string, fieldName: string): Date {
  const parsed = new Date(raw);
  const year = parsed.getUTCFullYear();
  if (Number.isNaN(parsed.getTime()) || year < 1 || year > 9999) {
    throw new PanoptesError('invalid_input', `${fieldName} must fall in years 1 to 9999 UTC.`);
  }
  return parsed;
}

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function sanitizeJsonValue(value: unknown, depth: number, seen: Set<object>): unknown {
  if (value === null) return null;
  switch (typeof value) {
    case 'boolean':
      return value;
    case 'number':
      return Number.isFinite(value) ? value : null;
    case 'string':
      return stripControlChars(value, 2048);
    case 'bigint':
      return value.toString();
    case 'object':
      break;
    default:
      return null;
  }
  if (depth >= 12 || seen.has(value)) return null;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.slice(0, 64).map((item) => sanitizeJsonValue(item, depth + 1, seen));
    }
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined || typeof v === 'function' || typeof v === 'symbol') continue;
      if (count >= 64) break;
      const cleanKey = stripControlChars(k, 64);
      if (!cleanKey || FORBIDDEN_JSON_KEYS.has(cleanKey)) continue;
      out[cleanKey] = sanitizeJsonValue(v, depth + 1, seen);
      count += 1;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

export function sanitizeSiemJsonObject(
  value: Record<string, unknown> | undefined
): Record<string, unknown> {
  if (!value) return {};
  const cleaned = sanitizeJsonValue(value, 0, new Set());
  return typeof cleaned === 'object' && cleaned !== null && !Array.isArray(cleaned)
    ? (cleaned as Record<string, unknown>)
    : {};
}

function nonEmptyOrNull(value: string | undefined, maxLen: number): string | null {
  if (value === undefined) return null;
  const cleaned = stripControlChars(value, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

function pinSourceName(collector: string, rawSourceName: string): string {
  const cleanCol = stripControlChars(collector, 64);
  const cleanSrc = stripControlChars(rawSourceName, 120) || 'siem';
  if (!cleanCol) return cleanSrc;
  if (cleanSrc === cleanCol || cleanSrc.startsWith(`${cleanCol}:`)) {
    return cleanSrc.slice(0, 120);
  }
  return `${cleanCol}:${cleanSrc}`.slice(0, 120);
}

async function ensureDailyPartitionForDate(db: TransactionSql, at: Date): Promise<void> {
  const dayIso = at.toISOString().slice(0, 10);
  if (dayIso < '2020-01-01' || dayIso > '2100-12-31') return;
  const suffix = dayIso.replaceAll('-', '');
  const partName = `public.siem_events_${suffix}`;
  const [existsRow] = await db<{ exists: boolean }[]>`
    select pg_catalog.to_regclass(${partName}) is not null as exists`;
  if (existsRow?.exists) return;
  try {
    await db.savepoint(async (sp) => {
      await sp`select public.ensure_telemetry_partitions(${dayIso}::date, 14)`;
    });
  } catch {
    // Fallback to siem_events_default if partition creation is contended or out of bounds.
  }
}

function normalizeIocValue(iocType: SiemIocType, raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || hasAsciiControlChars(trimmed)) {
    throw new PanoptesError(
      'invalid_input',
      'IOC value must be non-empty without control characters.'
    );
  }
  switch (iocType) {
    case 'ip': {
      const normalized = normalizeIpAddress(trimmed);
      if (!normalized) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid IPv4 or IPv6 address.');
      }
      return normalized;
    }
    case 'cidr': {
      const parsed = parseCidr(trimmed);
      if (!parsed) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid CIDR block.');
      }
      return parsed.canonical;
    }
    case 'domain': {
      let lower = trimmed.toLowerCase();
      if (lower.endsWith('.')) lower = lower.slice(0, -1);
      if (
        lower.length < 3 ||
        lower.length > 253 ||
        !lower.includes('.') ||
        !/^[a-z0-9.-]+$/.test(lower)
      ) {
        throw new PanoptesError('invalid_input', 'IOC value is not a valid domain name.');
      }
      return lower;
    }
    case 'sha256': {
      const clean = trimmed.toLowerCase().replace(/^sha256:/, '');
      if (!SHA256_HEX_PATTERN.test(clean)) {
        throw new PanoptesError(
          'invalid_input',
          'IOC value must be a 64-character SHA-256 hex digest.'
        );
      }
      return clean;
    }
    case 'user_agent': {
      const clean = stripControlChars(trimmed, 512);
      if (clean.length === 0) {
        throw new PanoptesError('invalid_input', 'User-agent IOC must not be blank.');
      }
      return clean;
    }
    case 'ja3': {
      const clean = trimmed.toLowerCase().replace(/^ja3:/, '');
      if (!JA3_HEX_PATTERN.test(clean)) {
        throw new PanoptesError(
          'invalid_input',
          'JA3 IOC must be a 32-character lowercase MD5 hex digest.'
        );
      }
      return clean;
    }
  }
}

// ---------------------------------------------------------------------------
// Shared Ingest Input/Output Schemas and Transactional Helper
// ---------------------------------------------------------------------------

export const SIEM_INGEST_FORMATS = [
  'auto',
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
] as const;

export const siemIngestInputSchema = z.strictObject({
  format: z.enum(SIEM_INGEST_FORMATS).default('auto'),
  source_name: dbSingleLineTextSchema(1, 120).optional(),
  records: z
    .array(z.union([z.string().max(16384), z.record(z.string(), z.unknown())]))
    .min(1)
    .max(SIEM_INGEST_BATCH_MAX),
});

export type SiemIngestInput = z.output<typeof siemIngestInputSchema>;

export const siemIngestOutputSchema = z.object({
  received: z.int().min(0),
  accepted: z.int().min(0),
  inserted: z.int().min(0),
  duplicates: z.int().min(0),
  rejected: z.int().min(0),
  ioc_hits: z.int().min(0),
  rule_hits: z.int().min(0),
});

export type SiemIngestOutput = z.output<typeof siemIngestOutputSchema>;

const SIEM_EVENT_INSERT_COLUMNS = [
  'observed_at',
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
  'attrs',
  'raw_digest',
] as const;

const ROLLUP_INSERT_COLUMNS = [
  'bucket_start',
  'source_type',
  'source_name',
  'event_count',
  'error_count',
  'blocked_count',
  'high_crit_count',
  'distinct_hosts',
  'distinct_actors',
  'distinct_src_ips',
  'updated_at',
] as const;

interface StoredRuleRow {
  id: string;
  rule_key: string;
  title: string;
  description: string;
  severity: Severity;
  enabled: boolean;
  builtin: boolean;
  definition: Record<string, unknown>;
  mitre_techniques: string[];
  last_run_at: Date | null;
  hits_24h: number;
  created_at: Date;
  updated_at: Date;
}

async function loadActiveCompiledRules(db: TransactionSql): Promise<{
  compiled: CompiledSiemRule[];
  dbRuleKeys: Set<string>;
}> {
  const storedRows = await db<StoredRuleRow[]>`
    select id, rule_key, title, description, severity, enabled, builtin, definition,
           mitre_techniques, last_run_at, hits_24h, created_at, updated_at
    from public.siem_correlation_rules`;

  const merged = new Map<string, SiemCorrelationRule>();
  for (const builtin of BUILTIN_SIEM_RULES) {
    merged.set(builtin.rule_key, builtin);
  }
  const dbRuleKeys = new Set<string>();
  for (const row of storedRows) {
    dbRuleKeys.add(row.rule_key);
    const parsedDef = siemRuleDefinitionSchema.safeParse(row.definition);
    if (!parsedDef.success) continue;
    merged.set(row.rule_key, {
      rule_key: row.rule_key,
      title: row.title,
      description: row.description,
      severity: row.severity,
      enabled: row.enabled,
      builtin: row.builtin,
      mitre_techniques: row.mitre_techniques,
      definition: parsedDef.data,
    });
  }

  const compiled: CompiledSiemRule[] = [];
  for (const rule of merged.values()) {
    if (!rule.enabled) continue;
    try {
      compiled.push(compileSiemRule(rule));
    } catch {
      // Skip malformed stored rule definitions defensively.
    }
  }
  return { compiled, dbRuleKeys };
}

export async function ingestSiemRecords(
  db: TransactionSql,
  input: SiemIngestInput,
  now: Date,
  options?: { pinCollector?: string | undefined }
): Promise<SiemIngestOutput> {
  const defaultSourceName = options?.pinCollector
    ? input.source_name
      ? pinSourceName(options.pinCollector, input.source_name)
      : stripControlChars(options.pinCollector, 120)
    : input.source_name?.trim();

  const lines = input.records.map((record) =>
    typeof record === 'string' ? record : JSON.stringify(record)
  );

  const formatHint: SiemParserFormat | undefined =
    input.format === 'auto' ? undefined : input.format;

  const parsed = parseSiemBatch(lines, {
    ...(formatHint !== undefined ? { formatHint } : {}),
    ...(defaultSourceName !== undefined ? { defaultSourceName } : {}),
    defaultTimestamp: now.toISOString(),
    defaultYear: now.getUTCFullYear(),
    maxLines: SIEM_INGEST_BATCH_MAX,
  });

  const received = input.records.length;
  const accepted = parsed.events.length;
  const rejected = parsed.rejected.length;

  if (accepted === 0) {
    return {
      received,
      accepted: 0,
      inserted: 0,
      duplicates: parsed.stats.duplicate_count,
      rejected,
      ioc_hits: 0,
      rule_hits: 0,
    };
  }

  const normalizedEvents: NormalizedSiemEvent[] = options?.pinCollector
    ? parsed.events.map((ev) => ({
        ...ev,
        source_name: pinSourceName(options.pinCollector!, ev.source_name),
      }))
    : parsed.events;

  await ensureDailyPartitionForDate(db, now);

  const insertedKeys = new Set<string>();
  for (let offset = 0; offset < normalizedEvents.length; offset += SIEM_INSERT_CHUNK_SIZE) {
    const chunk = normalizedEvents.slice(offset, offset + SIEM_INSERT_CHUNK_SIZE);
    const rows = chunk.map((ev) => ({
      observed_at: new Date(ev.observed_at),
      source_type: ev.source_type,
      source_name: stripControlChars(ev.source_name, 120) || 'siem',
      category: stripControlChars(ev.category, 80) || 'event',
      action: stripControlChars(ev.action, 120) || 'log',
      outcome: ev.outcome,
      severity: ev.severity,
      host: nonEmptyOrNull(ev.host, 255),
      actor: nonEmptyOrNull(ev.actor, 300),
      target: nonEmptyOrNull(ev.target, 500),
      src_ip: ev.src_ip ?? null,
      dest_ip: ev.dest_ip ?? null,
      src_country: ev.src_country ?? null,
      http_method: nonEmptyOrNull(ev.http_method, 16),
      http_path: nonEmptyOrNull(ev.http_path, 1024),
      http_status: ev.http_status ?? null,
      waf_action: ev.waf_action ?? null,
      waf_rule_id: nonEmptyOrNull(ev.waf_rule_id, 200),
      user_agent: nonEmptyOrNull(ev.user_agent, 512),
      message: nonEmptyOrNull(ev.message, 2000),
      tags: [...ev.tags],
      indicators: [...ev.indicators],
      mitre_techniques: [...ev.mitre_techniques],
      attrs: db.json(sanitizeSiemJsonObject(ev.attrs)),
      raw_digest: ev.raw_digest,
    }));

    const insertedRows = await db<{ observed_at: Date; raw_digest: string }[]>`
      insert into public.siem_events ${db(rows, SIEM_EVENT_INSERT_COLUMNS)}
      on conflict (observed_at, raw_digest) do nothing
      returning observed_at, raw_digest`;
    for (const row of insertedRows) {
      insertedKeys.add(`${row.observed_at.toISOString()}:${row.raw_digest}`);
    }
  }

  const newlyInsertedEvents = normalizedEvents.filter((ev) =>
    insertedKeys.has(`${new Date(ev.observed_at).toISOString()}:${ev.raw_digest}`)
  );
  const inserted = newlyInsertedEvents.length;
  const duplicates = parsed.stats.duplicate_count + (accepted - inserted);

  // Atomically update hourly rollups only for newly inserted events so retries are idempotent.
  if (newlyInsertedEvents.length > 0) {
    interface RollupBucket {
      bucketStart: Date;
      sourceType: SiemSourceType;
      sourceName: string;
      eventCount: number;
      errorCount: number;
      blockedCount: number;
      highCritCount: number;
      hosts: Set<string>;
      actors: Set<string>;
      srcIps: Set<string>;
    }
    const buckets = new Map<string, RollupBucket>();
    for (const ev of newlyInsertedEvents) {
      const ms = Date.parse(ev.observed_at);
      const bucketStart = new Date(Math.floor(ms / 3_600_000) * 3_600_000);
      const sourceName = stripControlChars(ev.source_name, 120) || 'siem';
      const key = `${bucketStart.toISOString()}\u0000${ev.source_type}\u0000${sourceName}`;
      let bucket = buckets.get(key);
      if (!bucket) {
        bucket = {
          bucketStart,
          sourceType: ev.source_type,
          sourceName,
          eventCount: 0,
          errorCount: 0,
          blockedCount: 0,
          highCritCount: 0,
          hosts: new Set<string>(),
          actors: new Set<string>(),
          srcIps: new Set<string>(),
        };
        buckets.set(key, bucket);
      }
      bucket.eventCount += 1;
      if (
        ev.outcome === 'failure' ||
        ev.outcome === 'denied' ||
        (ev.http_status !== undefined && ev.http_status >= 500)
      ) {
        bucket.errorCount += 1;
      }
      if (ev.outcome === 'blocked' || ev.waf_action === 'block' || ev.waf_action === 'rate_limit') {
        bucket.blockedCount += 1;
      }
      if (ev.severity === 'high' || ev.severity === 'critical') {
        bucket.highCritCount += 1;
      }
      if (ev.host) bucket.hosts.add(ev.host.toLowerCase());
      if (ev.actor) bucket.actors.add(ev.actor.toLowerCase());
      if (ev.src_ip) bucket.srcIps.add(ev.src_ip);
    }

    const rollupRows = [...buckets.values()].map((b) => ({
      bucket_start: b.bucketStart,
      source_type: b.sourceType,
      source_name: b.sourceName,
      event_count: b.eventCount,
      error_count: b.errorCount,
      blocked_count: b.blockedCount,
      high_crit_count: b.highCritCount,
      distinct_hosts: b.hosts.size,
      distinct_actors: b.actors.size,
      distinct_src_ips: b.srcIps.size,
      updated_at: now,
    }));

    await db`
      insert into public.siem_rollups_hourly ${db(rollupRows, ROLLUP_INSERT_COLUMNS)}
      on conflict (bucket_start, source_type, source_name) do update set
        event_count = public.siem_rollups_hourly.event_count + excluded.event_count,
        error_count = public.siem_rollups_hourly.error_count + excluded.error_count,
        blocked_count = public.siem_rollups_hourly.blocked_count + excluded.blocked_count,
        high_crit_count = public.siem_rollups_hourly.high_crit_count + excluded.high_crit_count,
        distinct_hosts = greatest(public.siem_rollups_hourly.distinct_hosts, excluded.distinct_hosts),
        distinct_actors = greatest(public.siem_rollups_hourly.distinct_actors, excluded.distinct_actors),
        distinct_src_ips = greatest(public.siem_rollups_hourly.distinct_src_ips, excluded.distinct_src_ips),
        updated_at = excluded.updated_at`;
  }

  let iocHits = 0;
  let ruleHits = 0;
  const evalEvents = newlyInsertedEvents;

  if (evalEvents.length > 0) {
    const activeIocRows = await db<
      {
        id: string;
        ioc_type: SiemIocType;
        ioc_value: string;
        severity: Severity;
        confidence: number;
        source: string;
        description: string | null;
        tags: string[];
        active: boolean;
        expires_at: Date | null;
      }[]
    >`
      select id, ioc_type, ioc_value, severity, confidence, source, description, tags, active, expires_at
      from public.siem_iocs
      where active and (expires_at is null or expires_at > ${now})`;

    if (activeIocRows.length > 0) {
      const iocEntries: SiemIocEntry[] = activeIocRows.map((r) => ({
        id: r.id,
        ioc_type: r.ioc_type,
        ioc_value: r.ioc_value,
        severity: r.severity,
        confidence: r.confidence,
        source: r.source,
        description: r.description,
        tags: r.tags,
        active: r.active,
        expires_at: r.expires_at,
      }));
      iocHits = matchSiemIocs(evalEvents, iocEntries, now).length;
    }

    const { compiled, dbRuleKeys } = await loadActiveCompiledRules(db);
    if (compiled.length > 0) {
      const ruleMatches = evaluateSiemRules(evalEvents, compiled);
      ruleHits = ruleMatches.length;

      if (ruleMatches.length > 0) {
        const hitCountsByKey = new Map<string, number>();
        for (const match of ruleMatches) {
          hitCountsByKey.set(match.rule_key, (hitCountsByKey.get(match.rule_key) ?? 0) + 1);
        }
        for (const [ruleKey, count] of hitCountsByKey) {
          if (dbRuleKeys.has(ruleKey)) {
            await db`
              update public.siem_correlation_rules
              set hits_24h = hits_24h + ${count},
                  last_run_at = ${now},
                  updated_at = ${now}
              where rule_key = ${ruleKey}`;
          } else {
            const builtin = BUILTIN_RULE_MAP.get(ruleKey);
            if (builtin) {
              await db`
                insert into public.siem_correlation_rules (
                  rule_key, title, description, severity, enabled, builtin,
                  definition, mitre_techniques, last_run_at, hits_24h, updated_at
                )
                values (
                  ${builtin.rule_key}, ${builtin.title}, ${builtin.description},
                  ${builtin.severity}, ${builtin.enabled}, true,
                  ${db.json(builtin.definition)}, ${[...builtin.mitre_techniques]}::text[],
                  ${now}, ${count}, ${now}
                )
                on conflict (rule_key) do update set
                  hits_24h = public.siem_correlation_rules.hits_24h + excluded.hits_24h,
                  last_run_at = excluded.last_run_at,
                  updated_at = excluded.updated_at`;
            }
          }
        }
      }
    }
  }

  return {
    received,
    accepted,
    inserted,
    duplicates,
    rejected,
    ioc_hits: iocHits,
    rule_hits: ruleHits,
  };
}

// ---------------------------------------------------------------------------
// Capability Definitions
// ---------------------------------------------------------------------------

export const siemIngest = defineCapability({
  name: 'siem.ingest',
  title: 'Ingest high-volume SIEM telemetry batch',
  description:
    'Parses and stores up to 10000 OCSF, CEF, Syslog, Cloud Audit, WAF/HTTP, or Kubernetes ' +
    'Audit events in daily-partitioned SIEM tables, updates hourly rollups atomically, matches ' +
    'active IOCs, and evaluates declarative zero-regex correlation rules.',
  scope: 'run',
  write: true,
  mcp: false,
  input: siemIngestInputSchema,
  output: siemIngestOutputSchema,
  async handler(ctx, input) {
    const pinCollector = ctx.actor.kind === 'token' ? ctx.actor.collector : undefined;
    return ingestSiemRecords(ctx.db, input, ctx.now(), { pinCollector });
  },
});

export const siemSearch = defineCapability({
  name: 'siem.search',
  title: 'Search partitioned SIEM events',
  description:
    'Queries normalized SIEM events within a bounded UTC window using partition pruning, ' +
    'with filters for source type, severity, outcome, host, actor, source IP, WAF rule id, and keyword text.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    since: z.iso.datetime({ offset: true }).optional(),
    until: z.iso.datetime({ offset: true }).optional(),
    source_type: z.enum(SIEM_SOURCE_TYPES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    outcome: z.enum(SIEM_OUTCOMES).optional(),
    host: storedTextSchema(1, 255).optional(),
    actor: storedTextSchema(1, 300).optional(),
    src_ip: z
      .string()
      .min(1)
      .max(64)
      .refine((v) => normalizeIpAddress(v) !== null, 'Expected a valid IPv4 or IPv6 address.')
      .optional(),
    waf_rule_id: storedTextSchema(1, 200).optional(),
    q: storedTextSchema(1, 200).optional(),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    items: z.array(siemEventRecordSchema),
    total_in_window: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const sinceDate =
      input.since !== undefined
        ? parseIsoTimestamp(input.since, 'since')
        : new Date(ctx.now().getTime() - DEFAULT_SEARCH_WINDOW_MS);
    const untilDate =
      input.until !== undefined ? parseIsoTimestamp(input.until, 'until') : undefined;
    if (untilDate !== undefined && untilDate <= sinceDate) {
      throw new PanoptesError('invalid_input', 'until must be after since.');
    }
    const normalizedSrcIp =
      input.src_ip !== undefined ? normalizeIpAddress(input.src_ip) : undefined;

    const predicate = db`
      observed_at >= ${sinceDate}
      ${untilDate === undefined ? db`` : db`and observed_at < ${untilDate}`}
      ${input.source_type === undefined ? db`` : db`and source_type = ${input.source_type}`}
      ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
      ${input.outcome === undefined ? db`` : db`and outcome = ${input.outcome}`}
      ${input.host === undefined ? db`` : db`and lower(host) = lower(${input.host})`}
      ${input.actor === undefined ? db`` : db`and lower(actor) = lower(${input.actor})`}
      ${normalizedSrcIp === undefined || normalizedSrcIp === null ? db`` : db`and src_ip = ${normalizedSrcIp}::inet`}
      ${input.waf_rule_id === undefined ? db`` : db`and waf_rule_id = ${input.waf_rule_id}`}
      ${
        input.q === undefined
          ? db``
          : db`and strpos(lower(
              coalesce(message, '') || ' ' || coalesce(action, '') || ' ' ||
              coalesce(category, '') || ' ' || coalesce(http_path, '') || ' ' ||
              coalesce(actor, '') || ' ' || coalesce(host, '') || ' ' || coalesce(target, '')
            ), lower(${input.q})) > 0`
      }`;

    const [countRow] = await db<{ total: number }[]>`
      select count(*)::int as total from public.siem_events where ${predicate}`;

    const rows = await db`
      select id::text as id, observed_at, received_at, source_type, source_name, category,
             action, outcome, severity, host, actor, target,
             host(src_ip) as src_ip, host(dest_ip) as dest_ip, src_country,
             http_method, http_path, http_status, waf_action, waf_rule_id, user_agent,
             message, tags, indicators, mitre_techniques, attrs, raw_digest
      from public.siem_events
      where ${predicate}
      order by observed_at desc, id desc
      limit ${input.limit}`;

    return {
      items: rows.map(siemEventFromRow),
      total_in_window: countRow?.total ?? 0,
    };
  },
});

export const siemStats = defineCapability({
  name: 'siem.stats',
  title: 'Summarize SIEM ingestion rollups and partitions',
  description:
    'Returns hourly event volume, blocked and high-severity counts, average events per second, ' +
    'per-source breakdowns from siem_rollups_hourly, and active PostgreSQL telemetry partition counts.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    hours: z.int().min(1).max(720).default(24),
  }),
  output: z.object({
    hours: z.int(),
    total_events: z.string(),
    error_events: z.string(),
    blocked_events: z.string(),
    high_crit_events: z.string(),
    avg_eps: z.number(),
    by_source: z.array(
      z.object({
        source_type: z.string(),
        source_name: untrustedTextSchema,
        event_count: z.string(),
        blocked_count: z.string(),
        high_crit_count: z.string(),
      })
    ),
    hourly: z.array(
      z.object({
        bucket_start: z.date(),
        event_count: z.string(),
        error_count: z.string(),
        blocked_count: z.string(),
        high_crit_count: z.string(),
      })
    ),
    siem_partition_count: z.int().min(0),
    edr_partition_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rawSinceMs = ctx.now().getTime() - input.hours * 3_600_000;
    const sinceBucket = new Date(Math.floor(rawSinceMs / 3_600_000) * 3_600_000);

    const [totals] = await db<
      {
        total_events: string;
        error_events: string;
        blocked_events: string;
        high_crit_events: string;
      }[]
    >`
      select
        coalesce(sum(event_count), 0)::text as total_events,
        coalesce(sum(error_count), 0)::text as error_events,
        coalesce(sum(blocked_count), 0)::text as blocked_events,
        coalesce(sum(high_crit_count), 0)::text as high_crit_events
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}`;

    const bySourceRows = await db<
      {
        source_type: string;
        source_name: string;
        event_count: string;
        blocked_count: string;
        high_crit_count: string;
      }[]
    >`
      select
        source_type,
        source_name,
        coalesce(sum(event_count), 0)::text as event_count,
        coalesce(sum(blocked_count), 0)::text as blocked_count,
        coalesce(sum(high_crit_count), 0)::text as high_crit_count
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}
      group by source_type, source_name
      order by sum(event_count) desc, source_type asc, source_name asc
      limit 100`;

    const hourlyRows = await db<
      {
        bucket_start: Date;
        event_count: string;
        error_count: string;
        blocked_count: string;
        high_crit_count: string;
      }[]
    >`
      select
        bucket_start,
        coalesce(sum(event_count), 0)::text as event_count,
        coalesce(sum(error_count), 0)::text as error_count,
        coalesce(sum(blocked_count), 0)::text as blocked_count,
        coalesce(sum(high_crit_count), 0)::text as high_crit_count
      from public.siem_rollups_hourly
      where bucket_start >= ${sinceBucket}
      group by bucket_start
      order by bucket_start asc`;

    const partRows = await db<{ parent_name: string; part_count: number }[]>`
      select parent.relname as parent_name, count(*)::int as part_count
      from pg_catalog.pg_inherits inh
      join pg_catalog.pg_class parent on parent.oid = inh.inhparent
      join pg_catalog.pg_namespace ns on ns.oid = parent.relnamespace
      where ns.nspname = 'public'
        and parent.relname in ('siem_events', 'edr_events')
      group by parent.relname`;

    let siemPartCount = 0;
    let edrPartCount = 0;
    for (const row of partRows) {
      if (row.parent_name === 'siem_events') siemPartCount = row.part_count;
      else if (row.parent_name === 'edr_events') edrPartCount = row.part_count;
    }

    const totalEventsStr = totals?.total_events ?? '0';
    const totalEventsNum = Number(totalEventsStr);
    const avgEps = Number.isFinite(totalEventsNum)
      ? Number((totalEventsNum / (input.hours * 3600)).toFixed(4))
      : 0;

    return {
      hours: input.hours,
      total_events: totalEventsStr,
      error_events: totals?.error_events ?? '0',
      blocked_events: totals?.blocked_events ?? '0',
      high_crit_events: totals?.high_crit_events ?? '0',
      avg_eps: avgEps,
      by_source: bySourceRows.map((row) => ({
        source_type: row.source_type,
        source_name: untrusted(row.source_name),
        event_count: row.event_count,
        blocked_count: row.blocked_count,
        high_crit_count: row.high_crit_count,
      })),
      hourly: hourlyRows.map((row) => ({
        bucket_start: row.bucket_start,
        event_count: row.event_count,
        error_count: row.error_count,
        blocked_count: row.blocked_count,
        high_crit_count: row.high_crit_count,
      })),
      siem_partition_count: siemPartCount,
      edr_partition_count: edrPartCount,
    };
  },
});

export const siemIocsList = defineCapability({
  name: 'siem.iocs_list',
  title: 'List SIEM threat-intelligence IOCs',
  description:
    'Lists structured indicators of compromise (IP, CIDR, domain, SHA-256, user agent, JA3) ' +
    'used for deterministic streaming SIEM matching.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    ioc_type: z.enum(SIEM_IOC_TYPES).optional(),
    active_only: z.boolean().default(true),
    limit: z.int().min(1).max(200).default(100),
  }),
  output: z.object({
    items: z.array(siemIocRecordSchema),
    active_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const [countRow] = await db<{ active_count: number }[]>`
      select count(*) filter (
        where active and (expires_at is null or expires_at > ${now})
      )::int as active_count
      from public.siem_iocs`;

    const rows = await db`
      select id, ioc_type, ioc_value, severity, confidence, source, description,
             tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at
      from public.siem_iocs
      where true
        ${input.ioc_type === undefined ? db`` : db`and ioc_type = ${input.ioc_type}`}
        ${input.active_only ? db`and active and (expires_at is null or expires_at > ${now})` : db``}
      order by active desc, updated_at desc, id desc
      limit ${input.limit}`;

    return {
      items: rows.map(siemIocFromRow),
      active_count: countRow?.active_count ?? 0,
    };
  },
});

export const siemIocUpsert = defineCapability({
  name: 'siem.ioc_upsert',
  title: 'Create or update a SIEM IOC',
  description:
    'Validates and upserts an indicator of compromise (IP, CIDR, domain, SHA-256, user agent, ' +
    'or JA3) into the deterministic SIEM threat-intel watchlist.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    ioc_type: z.enum(SIEM_IOC_TYPES),
    ioc_value: storedTextSchema(1, 512),
    severity: z.enum(SEVERITIES).default('high'),
    confidence: z.int().min(1).max(100).default(80),
    source: dbSingleLineTextSchema(1, 120).default('manual'),
    description: storedTextSchema(1, 1000).optional(),
    tags: z.array(dbSingleLineTextSchema(1, 64)).max(32).default([]),
    expires_at: z.iso.datetime({ offset: true }).nullable().optional(),
  }),
  output: siemIocRecordSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const canonicalValue = normalizeIocValue(input.ioc_type, input.ioc_value);
    const source = input.source.trim();
    const description =
      input.description !== undefined ? nonEmptyOrNull(input.description, 1000) : null;
    const expiresAt =
      input.expires_at !== undefined && input.expires_at !== null
        ? parseIsoTimestamp(input.expires_at, 'expires_at')
        : null;
    const createdByKind = ctx.actor.kind;
    const createdById = ctx.actor.kind === 'system' ? null : ctx.actor.id;

    const [row] = await db`
      insert into public.siem_iocs (
        ioc_type, ioc_value, severity, confidence, source, description, tags,
        active, expires_at, created_by_kind, created_by_id, updated_at
      )
      values (
        ${input.ioc_type}, ${canonicalValue}, ${input.severity}, ${input.confidence},
        ${source}, ${description}, ${input.tags}::text[],
        true, ${expiresAt}, ${createdByKind}, ${createdById}::uuid, ${now}
      )
      on conflict (ioc_type, ioc_value) do update set
        severity = excluded.severity,
        confidence = excluded.confidence,
        source = excluded.source,
        description = excluded.description,
        tags = excluded.tags,
        active = true,
        expires_at = excluded.expires_at,
        updated_at = excluded.updated_at
      returning id, ioc_type, ioc_value, severity, confidence, source, description,
                tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at`;

    if (!row) throw new Error('Failed to upsert SIEM IOC.');
    return siemIocFromRow(row);
  },
});

export const siemIocRevoke = defineCapability({
  name: 'siem.ioc_revoke',
  title: 'Revoke a SIEM IOC',
  description: 'Deactivates an indicator of compromise while preserving its audit history.',
  scope: 'triage',
  write: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    id: z.guid(),
    active: z.boolean(),
  }),
  async handler(ctx, input) {
    const [row] = await ctx.db<{ id: string; active: boolean }[]>`
      update public.siem_iocs
      set active = false, updated_at = ${ctx.now()}
      where id = ${input.id}::uuid
      returning id, active`;
    if (!row) {
      throw new PanoptesError('not_found', 'no SIEM IOC has this id');
    }
    return { id: row.id, active: row.active };
  },
});

export const siemRuleViewSchema = z.object({
  id: z.guid().nullable(),
  rule_key: z.string(),
  title: untrustedTextSchema,
  description: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  enabled: z.boolean(),
  builtin: z.boolean(),
  definition: untrustedTextSchema,
  mitre_techniques: z.array(z.string()),
  last_run_at: z.date().nullable(),
  hits_24h: z.int().min(0),
});
export type SiemRuleView = z.output<typeof siemRuleViewSchema>;

export const siemRulesList = defineCapability({
  name: 'siem.rules_list',
  title: 'List SIEM correlation rules',
  description:
    'Lists built-in and custom declarative zero-regex SIEM correlation rules with enabled state, ' +
    'MITRE ATT&CK techniques, and recent match counts.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    enabled_only: z.boolean().optional(),
  }),
  output: z.object({
    items: z.array(siemRuleViewSchema),
    builtin_count: z.int().min(0),
    custom_count: z.int().min(0),
    enabled_count: z.int().min(0),
  }),
  async handler(ctx, input) {
    const storedRows = await ctx.db<StoredRuleRow[]>`
      select id, rule_key, title, description, severity, enabled, builtin, definition,
             mitre_techniques, last_run_at, hits_24h, created_at, updated_at
      from public.siem_correlation_rules
      order by builtin desc, rule_key asc`;

    const storedByKey = new Map<string, StoredRuleRow>(
      storedRows.map((row) => [row.rule_key, row])
    );

    const allItems: SiemRuleView[] = [];
    for (const builtin of BUILTIN_SIEM_RULES) {
      const override = storedByKey.get(builtin.rule_key);
      if (override) {
        allItems.push({
          id: override.id,
          rule_key: override.rule_key,
          title: untrusted(override.title),
          description: untrusted(override.description),
          severity: override.severity,
          enabled: override.enabled,
          builtin: true,
          definition: untrustedJson(override.definition),
          mitre_techniques: override.mitre_techniques,
          last_run_at: override.last_run_at,
          hits_24h: override.hits_24h,
        });
      } else {
        allItems.push({
          id: null,
          rule_key: builtin.rule_key,
          title: untrusted(builtin.title),
          description: untrusted(builtin.description),
          severity: builtin.severity,
          enabled: builtin.enabled,
          builtin: true,
          definition: untrustedJson(builtin.definition),
          mitre_techniques: [...builtin.mitre_techniques],
          last_run_at: null,
          hits_24h: 0,
        });
      }
    }

    for (const row of storedRows) {
      if (BUILTIN_RULE_MAP.has(row.rule_key)) continue;
      allItems.push({
        id: row.id,
        rule_key: row.rule_key,
        title: untrusted(row.title),
        description: untrusted(row.description),
        severity: row.severity,
        enabled: row.enabled,
        builtin: false,
        definition: untrustedJson(row.definition),
        mitre_techniques: row.mitre_techniques,
        last_run_at: row.last_run_at,
        hits_24h: row.hits_24h,
      });
    }

    const builtinCount = allItems.filter((item) => item.builtin).length;
    const customCount = allItems.length - builtinCount;
    const enabledCount = allItems.filter((item) => item.enabled).length;
    const items = input.enabled_only === true ? allItems.filter((item) => item.enabled) : allItems;

    return {
      items,
      builtin_count: builtinCount,
      custom_count: customCount,
      enabled_count: enabledCount,
    };
  },
});

export const siemRuleSave = defineCapability({
  name: 'siem.rule_save',
  title: 'Save a SIEM correlation rule',
  description:
    'Validates, compiles, and saves a declarative zero-regex SIEM correlation rule or updates ' +
    'an existing rule configuration. Admin only.',
  scope: 'admin',
  write: true,
  mcp: false,
  input: z.strictObject({
    rule_key: z.string().regex(RULE_KEY_PATTERN),
    title: dbSingleLineTextSchema(1, 200),
    description: storedTextSchema(1, 2000).refine(
      (s) => s.trim().length > 0,
      'description must not be blank'
    ),
    severity: z.enum(SEVERITIES),
    enabled: z.boolean().default(true),
    mitre_techniques: z.array(dbSingleLineTextSchema(1, 32)).max(16).default([]),
    definition: siemRuleDefinitionSchema,
  }),
  output: siemCorrelationRuleRecordSchema,
  async handler(ctx, input) {
    const isBuiltin = BUILTIN_RULE_MAP.has(input.rule_key);
    try {
      compileSiemRule({
        rule_key: input.rule_key,
        title: input.title.trim(),
        description: input.description.trim(),
        severity: input.severity,
        enabled: input.enabled,
        builtin: isBuiltin,
        mitre_techniques: input.mitre_techniques,
        definition: input.definition,
      });
    } catch {
      throw new PanoptesError(
        'invalid_input',
        'SIEM correlation rule definition failed validation.'
      );
    }

    const now = ctx.now();
    const [row] = await ctx.db`
      insert into public.siem_correlation_rules (
        rule_key, title, description, severity, enabled, builtin,
        definition, mitre_techniques, updated_at
      )
      values (
        ${input.rule_key}, ${input.title.trim()}, ${input.description.trim()},
        ${input.severity}, ${input.enabled}, ${isBuiltin},
        ${ctx.db.json(input.definition)}, ${input.mitre_techniques}::text[], ${now}
      )
      on conflict (rule_key) do update set
        title = excluded.title,
        description = excluded.description,
        severity = excluded.severity,
        enabled = excluded.enabled,
        definition = excluded.definition,
        mitre_techniques = excluded.mitre_techniques,
        updated_at = excluded.updated_at
      returning id, rule_key, title, description, severity, enabled, builtin, definition,
                mitre_techniques, last_run_at, hits_24h, created_at, updated_at`;

    if (!row) throw new Error('Failed to save SIEM correlation rule.');
    return siemCorrelationRuleFromRow(row);
  },
});

function computeStoryConfidence(story: CrossLayerAttackStory): number {
  const layerScore = 0.2 * Math.min(story.layers_involved.length, 4);
  const timelineScore = 0.04 * Math.min(story.timeline.length, 5);
  const sevBonus = story.severity === 'critical' ? 0.1 : story.severity === 'high' ? 0.05 : 0;
  return Number(
    Math.min(0.99, Math.max(0.5, 0.25 + layerScore + timelineScore + sevBonus)).toFixed(2)
  );
}

function buildStoryTitle(story: CrossLayerAttackStory): string {
  const stages =
    story.kill_chain_stages.length > 0
      ? story.kill_chain_stages.slice(0, 3).join(' -> ')
      : story.layers_involved.join(' + ');
  const anchor = story.shared_pivots[0] ?? 'correlated activity';
  return stripControlChars(`${stages} on ${anchor}`, 240);
}

interface RawSiemStoryRow {
  observed_at: Date;
  source_type: SiemSourceType;
  source_name: string;
  category: string;
  action: string;
  outcome: SiemOutcome;
  severity: Severity;
  host: string | null;
  actor: string | null;
  target: string | null;
  src_ip: string | null;
  dest_ip: string | null;
  src_country: string | null;
  http_method: string | null;
  http_path: string | null;
  http_status: number | null;
  waf_action: SiemWafAction | null;
  waf_rule_id: string | null;
  user_agent: string | null;
  message: string | null;
  tags: string[];
  indicators: string[];
  mitre_techniques: string[];
  attrs: Record<string, unknown>;
  raw_digest: string;
}

interface RawEdrStoryRow {
  fingerprint: string;
  rule_id: string;
  sensor_id: string | null;
  hostname: string;
  container_id: string | null;
  image_digest: string | null;
  severity: Severity;
  title: string;
  summary: string;
  mitre_techniques: string[];
  runtime_evidence: Record<string, unknown>;
  event_count: number;
  first_seen_at: Date;
  last_seen_at: Date;
}

interface RawBehavioralInsightRow {
  id: string;
  subject_kind: string;
  subject_id: string;
  pattern_class: string;
  anomaly_score: number;
  severity: Severity;
  title: string;
  summary: string;
  mitre_techniques: string[];
  evidence: Record<string, unknown>;
  last_seen_at: Date;
}

interface RawFindingStoryRow {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: string;
  location: Record<string, unknown> | null;
  evidence: Record<string, unknown> | null;
  asset_key: string;
  asset_name: string;
  asset_kind: string;
  asset_attrs: Record<string, unknown> | null;
}

function pickStr(
  obj: Record<string, unknown> | null | undefined,
  keys: readonly string[]
): string | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
  }
  return undefined;
}

export const siemAttackStories = defineCapability({
  name: 'siem.attack_stories',
  title: 'Correlate cross-layer attack stories',
  description:
    'Correlates recent SIEM events, open eBPF kernel EDR detections, behavioral ML insights, ' +
    'and open findings sharing host, container, actor, IP, route, or image pivots into unified ' +
    'MITRE ATT&CK kill-chain timelines with temporary mitigation and root-cause guidance.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    hours: z.int().min(1).max(168).default(24),
    limit: z.int().min(1).max(25).default(10),
  }),
  output: z.object({
    stories: z.array(
      z.object({
        story_id: z.string(),
        title: untrustedTextSchema,
        severity: z.enum(SEVERITIES),
        confidence: z.number(),
        shared_entities: z.array(untrustedTextSchema),
        layers: z.array(z.string()),
        mitre_techniques: z.array(z.string()),
        summary: untrustedTextSchema,
        timeline: z.array(
          z.object({
            at: z.string(),
            layer: z.string(),
            title: untrustedTextSchema,
            severity: z.enum(SEVERITIES),
          })
        ),
        temporary_mitigation_guidance: z.string(),
        root_cause_remediation_guidance: z.string(),
      })
    ),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const since = new Date(ctx.now().getTime() - input.hours * 3_600_000);

    const siemRows = await db<RawSiemStoryRow[]>`
      select observed_at, source_type, source_name, category, action, outcome, severity,
             host, actor, target, host(src_ip) as src_ip, host(dest_ip) as dest_ip,
             src_country, http_method, http_path, http_status, waf_action, waf_rule_id,
             user_agent, message, tags, indicators, mitre_techniques, attrs, raw_digest
      from public.siem_events
      where observed_at >= ${since}
        and (
          severity in ('medium', 'high', 'critical')
          or outcome in ('blocked', 'denied')
        )
      order by observed_at desc
      limit 1000`;

    const edrRows = await db<RawEdrStoryRow[]>`
      select fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
             severity, title, summary, mitre_techniques, runtime_evidence,
             event_count, first_seen_at, last_seen_at
      from public.edr_detections
      where status in ('open', 'investigating')
        and last_seen_at >= ${since}
      order by last_seen_at desc
      limit 200`;

    const insightRows = await db<RawBehavioralInsightRow[]>`
      select id, subject_kind, subject_id, pattern_class, anomaly_score, severity,
             title, summary, mitre_techniques, evidence, last_seen_at
      from public.behavioral_insights
      where status in ('open', 'acknowledged', 'promoted_to_case')
        and last_seen_at >= ${since}
      order by anomaly_score desc, last_seen_at desc
      limit 200`;

    const findingRows = await db<RawFindingStoryRow[]>`
      select f.id, f.rule_id, f.title, f.severity, f.status, f.location, f.evidence,
             a.key as asset_key, a.name as asset_name, a.kind as asset_kind, a.attrs as asset_attrs
      from public.findings f
      join public.assets a on a.id = f.asset_id
      where f.status in ('open', 'triaged', 'awaiting_promotion')
      order by f.last_seen_at desc
      limit 300`;

    const siemEvents: NormalizedSiemEvent[] = siemRows.map((row) => ({
      observed_at: row.observed_at.toISOString(),
      source_type: row.source_type,
      source_name: row.source_name,
      category: row.category,
      action: row.action,
      outcome: row.outcome,
      severity: row.severity,
      ...(row.host !== null ? { host: row.host } : {}),
      ...(row.actor !== null ? { actor: row.actor } : {}),
      ...(row.target !== null ? { target: row.target } : {}),
      ...(row.src_ip !== null ? { src_ip: row.src_ip } : {}),
      ...(row.dest_ip !== null ? { dest_ip: row.dest_ip } : {}),
      ...(row.src_country !== null ? { src_country: row.src_country } : {}),
      ...(row.http_method !== null ? { http_method: row.http_method } : {}),
      ...(row.http_path !== null ? { http_path: row.http_path } : {}),
      ...(row.http_status !== null ? { http_status: row.http_status } : {}),
      ...(row.waf_action !== null ? { waf_action: row.waf_action } : {}),
      ...(row.waf_rule_id !== null ? { waf_rule_id: row.waf_rule_id } : {}),
      ...(row.user_agent !== null ? { user_agent: row.user_agent } : {}),
      ...(row.message !== null ? { message: row.message } : {}),
      tags: row.tags,
      indicators: row.indicators,
      mitre_techniques: row.mitre_techniques,
      attrs: row.attrs,
      raw_digest: row.raw_digest,
    }));

    const edrDetections: EdrDetection[] = edrRows.map((row) => {
      const ev = row.runtime_evidence;
      const destIp = pickStr(ev, ['dest_ip']);
      const wafHintRaw =
        typeof ev.waf_mitigation_hint === 'object' && ev.waf_mitigation_hint !== null
          ? (ev.waf_mitigation_hint as Record<string, unknown>)
          : undefined;
      const routeHint = pickStr(wafHintRaw, ['route_hint']) ?? pickStr(ev, ['route']);
      return {
        fingerprint: row.fingerprint,
        rule_id: row.rule_id,
        severity: row.severity,
        mitre_techniques: row.mitre_techniques,
        title: row.title,
        summary: row.summary,
        host: row.hostname,
        ...(row.sensor_id !== null ? { sensor_id: row.sensor_id } : {}),
        ...(row.container_id !== null ? { container_id: row.container_id } : {}),
        ...(row.image_digest !== null ? { image_digest: row.image_digest } : {}),
        process_chain: [],
        process_chain_text: '',
        waf_mitigation_hint: routeHint
          ? {
              classification: 'temporary_mitigation',
              is_remediation: false,
              remediation_required: true,
              attack_class: 'command_injection_rce',
              route_hint: routeHint,
              rationale: 'Runtime route correlation.',
              disclaimer: '',
            }
          : null,
        runtime_evidence: {
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          pid: typeof ev.pid === 'number' ? ev.pid : 0,
          ppid: typeof ev.ppid === 'number' ? ev.ppid : 0,
          uid: typeof ev.uid === 'number' ? ev.uid : 0,
          comm: pickStr(ev, ['comm']) ?? 'unknown',
          ...(destIp !== undefined ? { dest_ip: destIp } : {}),
          matched_signals: [],
          raw_digests: [],
          event_count: row.event_count,
          first_seen_at: row.first_seen_at.toISOString(),
          last_seen_at: row.last_seen_at.toISOString(),
        },
        event_count: row.event_count,
        first_seen_at: row.first_seen_at.toISOString(),
        last_seen_at: row.last_seen_at.toISOString(),
      };
    });

    const behavioralInsights: BehavioralInsightSignal[] = insightRows.map((row) => ({
      id: row.id,
      subject_kind: row.subject_kind,
      subject_id: row.subject_id,
      pattern_class: row.pattern_class,
      anomaly_score: row.anomaly_score,
      severity: row.severity,
      title: row.title,
      summary: row.summary,
      observed_at: row.last_seen_at.toISOString(),
      mitre_techniques: row.mitre_techniques,
      host: pickStr(row.evidence, ['host', 'hostname']),
      src_ip: pickStr(row.evidence, ['src_ip', 'ip']),
      container_id: pickStr(row.evidence, ['container_id']),
      route: pickStr(row.evidence, ['route', 'http_path']),
    }));

    const openFindings: RuntimeCorrelatableFinding[] = findingRows.map((row) => ({
      id: row.id,
      rule_id: row.rule_id,
      title: row.title,
      severity: row.severity,
      status: row.status,
      asset_key: row.asset_key,
      asset_kind: row.asset_kind,
      image_digest:
        pickStr(row.evidence, ['image_digest', 'digest']) ??
        pickStr(row.asset_attrs, ['image_digest', 'digest']) ??
        (row.asset_kind === 'container_image' && row.asset_key.includes('sha256:')
          ? row.asset_key
          : undefined),
      host:
        pickStr(row.evidence, ['host', 'hostname']) ??
        pickStr(row.asset_attrs, ['host', 'hostname']) ??
        (row.asset_kind === 'runtime' ? row.asset_name : undefined),
      route:
        pickStr(row.location, ['route', 'endpoint', 'http_path']) ??
        pickStr(row.evidence, ['route', 'endpoint', 'http_path']),
      file_path: pickStr(row.location, ['path', 'file', 'file_path']),
    }));

    const correlated = correlateCrossLayerAttackStory({
      siem_events: siemEvents,
      edr_detections: edrDetections,
      behavioral_insights: behavioralInsights,
      open_findings: openFindings,
      window_seconds: input.hours * 3600,
    });

    return {
      stories: correlated.slice(0, input.limit).map((story) => ({
        story_id: story.story_key,
        title: untrusted(buildStoryTitle(story)),
        severity: story.severity,
        confidence: computeStoryConfidence(story),
        shared_entities: story.shared_pivots.map((pivot) => untrusted(pivot)),
        layers: [...story.layers_involved],
        mitre_techniques: [...story.mitre_techniques],
        summary: untrusted(story.executive_summary),
        timeline: story.timeline.map((entry) => ({
          at: entry.timestamp,
          layer: entry.layer,
          title: untrusted(entry.title),
          severity: entry.severity,
        })),
        temporary_mitigation_guidance:
          `${story.immediate_temporary_mitigation.summary} ${story.immediate_temporary_mitigation.actions.join(' ')} ${story.immediate_temporary_mitigation.disclaimer}`.trim(),
        root_cause_remediation_guidance:
          `${story.root_cause_remediation.summary} ${story.root_cause_remediation.actions.join(' ')}`.trim(),
      })),
    };
  },
});

export const siemCapabilities: readonly Capability<unknown, unknown>[] = Object.freeze([
  siemIngest,
  siemSearch,
  siemStats,
  siemIocsList,
  siemIocUpsert,
  siemIocRevoke,
  siemRulesList,
  siemRuleSave,
  siemAttackStories,
]);
