// Streaming HTTP intake endpoints for high-volume SIEM logs (/v1/siem/ingest),
// eBPF kernel EDR telemetry (/v1/edr/ingest), and EDR sensor heartbeats (/v1/edr/heartbeat).
// Mirrors apps/api/src/otlp.ts security guarantees: service-only Bearer authentication,
// strict Content-Type and Content-Encoding validation, bounded streaming body reads,
// gzip decompression bombs blocked with HTTP 413, and transactional DB writes with audit logging.

import { promisify } from 'node:util';
import { gunzip } from 'node:zlib';
import type { Context } from 'hono';
import {
  EDR_INGEST_BATCH_MAX,
  INVOKE_TIMEOUT_MS,
  SIEM_INGEST_BATCH_MAX,
  SIEM_INGEST_FORMATS,
  actorAllows,
  auditArgs,
  edrHeartbeatInputSchema,
  ingestEdrEvents,
  ingestSiemRecords,
  recordEdrHeartbeat,
  redact,
  writeAudit,
  type Actor,
} from '@panoptes/capabilities';
import { EDR_PRODUCERS, PanoptesError, type EdrProducer } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import type { Access } from './auth.js';
import { BodyLimit, boundedBody, publicError } from './request.js';

const SIEM_MAX_BYTES = 10 * 1024 * 1024;
const EDR_MAX_BYTES = 5 * 1024 * 1024;
const HEARTBEAT_MAX_BYTES = 64 * 1024;

const SIEM_ALLOWED_MIMES = new Set([
  'application/x-ndjson',
  'application/ndjson',
  'application/json',
  'text/plain',
]);
const EDR_ALLOWED_MIMES = new Set([
  'application/x-ndjson',
  'application/ndjson',
  'application/json',
]);
const ALLOWED_ENCODINGS = new Set(['gzip', 'identity']);

const unzip = promisify(gunzip);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasControlOrMalformedChars(value: string): boolean {
  if (!value.isWellFormed()) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function parseMime(c: Context): string | undefined {
  return c.req.header('content-type')?.split(';')[0]?.trim().toLowerCase();
}

function parseEncoding(c: Context): string {
  return c.req.header('content-encoding')?.trim().toLowerCase() || 'identity';
}

async function authenticateTelemetryActor(
  c: Context,
  access: Access,
  db: Sql,
  capability: string
): Promise<Extract<Actor, { kind: 'token' }>> {
  const actor = await access.actor(c, true);
  const allowedCollector = actor.kind === 'token' && Boolean(actor.collector) && !actor.ci;
  const allowedServiceRun =
    actor.kind === 'token' && !actor.ci && !actor.collector && actorAllows(actor, 'run');

  if (!allowedCollector && !allowedServiceRun) {
    try {
      await writeAudit(db, {
        actor,
        capability,
        args: auditArgs({}),
        outcome: 'denied',
        errorCode: 'forbidden',
      });
    } catch {
      // Preserve forbidden status even if audit write fails.
    }
    throw new PanoptesError('forbidden', 'A collector or run-scoped service grant is required.');
  }
  return actor;
}

async function assertLiveTokenGrant(
  tx: TransactionSql,
  actor: Extract<Actor, { kind: 'token' }>,
  now: Date
): Promise<void> {
  if (!actor.collector) return;
  const [owner] = await tx`
    select id from accounts
    where id = ${actor.ownerAccountId}
      and role = 'admin'
      and disabled_at is null
    for share`;
  const [grant] = await tx`
    select id from api_tokens
    where id = ${actor.id}
      and owner_account_id = ${actor.ownerAccountId}
      and revoked_at is null
      and expires_at > ${now}
      and ci is null
      and collector is not distinct from ${actor.collector}::text
    for share`;
  if (!owner || !grant) {
    throw new PanoptesError('forbidden', 'The collector grant is no longer active.');
  }
}

async function readBoundedText(
  c: Context,
  maxBytes: number,
  gzip: boolean,
  invalidMessage: string
): Promise<string> {
  try {
    const raw = await boundedBody(c, maxBytes);
    const decoded = gzip ? await unzip(raw, { maxOutputLength: maxBytes }) : raw;
    return new TextDecoder('utf-8', { fatal: true }).decode(decoded);
  } catch (error) {
    if (
      error instanceof BodyLimit ||
      (error instanceof Error && 'code' in error && error.code === 'ERR_BUFFER_TOO_LARGE')
    ) {
      throw new BodyLimit();
    }
    throw new PanoptesError('invalid_input', invalidMessage);
  }
}

function splitNonEmptyLines(text: string): string[] {
  const lines: string[] = [];
  let start = 0;
  for (let i = 0; i <= text.length; i += 1) {
    if (i === text.length || text.charCodeAt(i) === 0x0a) {
      let end = i;
      if (end > start && text.charCodeAt(end - 1) === 0x0d) end -= 1;
      const line = text.slice(start, end).trim();
      if (line.length > 0) lines.push(line);
      start = i + 1;
    }
  }
  return lines;
}

function handleTelemetryError(c: Context, error: unknown, limitMessage: string) {
  if (error instanceof BodyLimit) {
    return c.json({ message: limitMessage }, 413);
  }
  const { code, message } = publicError(error);
  if (code === 'unauthenticated') {
    c.header('www-authenticate', 'Bearer');
    return c.json({ message }, 401);
  }
  if (code === 'forbidden') return c.json({ message }, 403);
  if (code === 'invalid_input') return c.json({ message }, 400);
  c.header('retry-after', '5');
  return c.json({ message }, code === 'rate_limited' ? 429 : 503);
}

// ---------------------------------------------------------------------------
// POST /v1/siem/ingest
// ---------------------------------------------------------------------------

export async function receiveSiemIngest(c: Context, access: Access, db: Sql, now: () => Date) {
  try {
    const actor = await authenticateTelemetryActor(c, access, db, 'siem.ingest');
    const mime = parseMime(c);
    const coding = parseEncoding(c);
    if (!mime || !SIEM_ALLOWED_MIMES.has(mime) || !ALLOWED_ENCODINGS.has(coding)) {
      return c.json(
        {
          message:
            'Send application/x-ndjson, application/ndjson, application/json, or text/plain with gzip or no compression.',
        },
        415
      );
    }

    const queryFormat = c.req.query('format');
    let format: (typeof SIEM_INGEST_FORMATS)[number] = 'auto';
    if (queryFormat !== undefined) {
      if (!(SIEM_INGEST_FORMATS as readonly string[]).includes(queryFormat)) {
        return c.json({ message: 'Unsupported SIEM format parameter.' }, 400);
      }
      format = queryFormat as (typeof SIEM_INGEST_FORMATS)[number];
    }
    const querySourceName = c.req.query('source_name');
    if (querySourceName !== undefined && hasControlOrMalformedChars(querySourceName)) {
      return c.json(
        { message: 'source_name must not contain control characters or malformed Unicode.' },
        400
      );
    }
    let sourceName = querySourceName?.trim() || undefined;

    const text = await readBoundedText(
      c,
      SIEM_MAX_BYTES,
      coding === 'gzip',
      'Invalid SIEM telemetry payload.'
    );

    let records: (string | Record<string, unknown>)[];
    if (mime === 'application/json') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        return c.json({ message: 'Malformed JSON body.' }, 400);
      }
      if (Array.isArray(parsed)) {
        if (parsed.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
        records = [];
        for (const item of parsed) {
          if (typeof item === 'string' || isRecord(item)) records.push(item);
          else return c.json({ message: 'SIEM records must be strings or JSON objects.' }, 400);
        }
      } else if (isRecord(parsed)) {
        if (Array.isArray(parsed.records)) {
          if (parsed.records.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
          if (typeof parsed.format === 'string') {
            if (!(SIEM_INGEST_FORMATS as readonly string[]).includes(parsed.format)) {
              return c.json({ message: 'Unsupported SIEM format field.' }, 400);
            }
            format = parsed.format as (typeof SIEM_INGEST_FORMATS)[number];
          }
          if (typeof parsed.source_name === 'string') {
            if (hasControlOrMalformedChars(parsed.source_name)) {
              return c.json(
                {
                  message: 'source_name must not contain control characters or malformed Unicode.',
                },
                400
              );
            }
            if (parsed.source_name.trim().length > 0) {
              sourceName = parsed.source_name.trim();
            }
          }
          records = [];
          for (const item of parsed.records) {
            if (typeof item === 'string' || isRecord(item)) records.push(item);
            else return c.json({ message: 'SIEM records must be strings or JSON objects.' }, 400);
          }
        } else if (Array.isArray(parsed.Records)) {
          if (parsed.Records.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
          records = [];
          for (const item of parsed.Records) {
            if (isRecord(item)) records.push(item);
            else
              return c.json({ message: 'Cloud audit Records entries must be JSON objects.' }, 400);
          }
        } else {
          records = [parsed];
        }
      } else {
        return c.json({ message: 'Expected a JSON object or array.' }, 400);
      }
    } else {
      const lines = splitNonEmptyLines(text);
      if (lines.length > SIEM_INGEST_BATCH_MAX) throw new BodyLimit();
      records = lines;
    }

    if (records.length === 0) {
      return c.json({ message: 'Provide at least one SIEM record.' }, 400);
    }
    if (sourceName !== undefined) {
      if (hasControlOrMalformedChars(sourceName)) {
        return c.json(
          { message: 'source_name must not contain control characters or malformed Unicode.' },
          400
        );
      }
      if (sourceName.length > 120) {
        return c.json({ message: 'source_name must be at most 120 characters.' }, 400);
      }
    }

    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, actor, at);
      const res = await ingestSiemRecords(
        tx,
        {
          format,
          ...(sourceName !== undefined ? { source_name: sourceName } : {}),
          records,
        },
        at,
        { pinCollector: actor.collector }
      );
      await writeAudit(tx, {
        actor,
        capability: 'siem.ingest',
        args: auditArgs(
          redact({
            transport: 'http',
            format,
            ...(sourceName !== undefined ? { source_name: sourceName } : {}),
            received: res.received,
            inserted: res.inserted,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return res;
    });

    return c.json(output, 200);
  } catch (error) {
    return handleTelemetryError(
      c,
      error,
      'Limit SIEM batches to 10 MiB before and after decoding and 10,000 records.'
    );
  }
}

// ---------------------------------------------------------------------------
// POST /v1/edr/ingest
// ---------------------------------------------------------------------------

export async function receiveEdrIngest(c: Context, access: Access, db: Sql, now: () => Date) {
  try {
    const actor = await authenticateTelemetryActor(c, access, db, 'edr.ingest');
    const mime = parseMime(c);
    const coding = parseEncoding(c);
    if (!mime || !EDR_ALLOWED_MIMES.has(mime) || !ALLOWED_ENCODINGS.has(coding)) {
      return c.json(
        {
          message:
            'Send application/x-ndjson, application/ndjson, or application/json with gzip or no compression.',
        },
        415
      );
    }

    const querySensorKey = c.req.query('sensor_key');
    if (querySensorKey !== undefined && hasControlOrMalformedChars(querySensorKey)) {
      return c.json(
        { message: 'sensor_key must not contain control characters or malformed Unicode.' },
        400
      );
    }
    let sensorKey = querySensorKey?.trim() || undefined;
    const queryProducer = c.req.query('producer');
    let producer: EdrProducer | undefined;
    if (queryProducer !== undefined) {
      if (!(EDR_PRODUCERS as readonly string[]).includes(queryProducer)) {
        return c.json({ message: 'Unsupported EDR producer parameter.' }, 400);
      }
      producer = queryProducer as EdrProducer;
    }

    const text = await readBoundedText(
      c,
      EDR_MAX_BYTES,
      coding === 'gzip',
      'Invalid EDR telemetry payload.'
    );

    let events: unknown[];
    if (mime === 'application/json') {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        return c.json({ message: 'Malformed JSON body.' }, 400);
      }
      if (Array.isArray(parsed)) {
        if (parsed.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
        events = parsed;
      } else if (isRecord(parsed)) {
        if (Array.isArray(parsed.events)) {
          if (parsed.events.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
          if (typeof parsed.sensor_key === 'string') {
            if (hasControlOrMalformedChars(parsed.sensor_key)) {
              return c.json(
                { message: 'sensor_key must not contain control characters or malformed Unicode.' },
                400
              );
            }
            if (parsed.sensor_key.trim().length > 0) {
              sensorKey = parsed.sensor_key.trim();
            }
          }
          if (typeof parsed.producer === 'string') {
            if (!(EDR_PRODUCERS as readonly string[]).includes(parsed.producer)) {
              return c.json({ message: 'Unsupported EDR producer field.' }, 400);
            }
            producer = parsed.producer as EdrProducer;
          }
          events = parsed.events;
        } else {
          events = [parsed];
        }
      } else {
        return c.json({ message: 'Expected a JSON object or array.' }, 400);
      }
    } else {
      const lines = splitNonEmptyLines(text);
      if (lines.length > EDR_INGEST_BATCH_MAX) throw new BodyLimit();
      events = lines.map((line) => {
        if (line.startsWith('{')) {
          try {
            return JSON.parse(line) as unknown;
          } catch {
            return line;
          }
        }
        return line;
      });
    }

    if (events.length === 0) {
      return c.json({ message: 'Provide at least one EDR event.' }, 400);
    }
    if (sensorKey !== undefined) {
      if (hasControlOrMalformedChars(sensorKey)) {
        return c.json(
          { message: 'sensor_key must not contain control characters or malformed Unicode.' },
          400
        );
      }
      if (sensorKey.length > 200) {
        return c.json({ message: 'sensor_key must be at most 200 characters.' }, 400);
      }
    }

    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, actor, at);
      const res = await ingestEdrEvents(
        tx,
        {
          ...(sensorKey !== undefined ? { sensor_key: sensorKey } : {}),
          ...(producer !== undefined ? { producer } : {}),
          events,
        },
        at,
        { pinCollector: actor.collector }
      );
      await writeAudit(tx, {
        actor,
        capability: 'edr.ingest',
        args: auditArgs(
          redact({
            transport: 'http',
            ...(sensorKey !== undefined ? { sensor_key: sensorKey } : {}),
            ...(producer !== undefined ? { producer } : {}),
            received: res.received,
            inserted: res.inserted,
            detections_upserted: res.detections_upserted,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return res;
    });

    return c.json(output, 200);
  } catch (error) {
    return handleTelemetryError(
      c,
      error,
      'Limit EDR batches to 5 MiB before and after decoding and 5,000 events.'
    );
  }
}

// ---------------------------------------------------------------------------
// POST /v1/edr/heartbeat
// ---------------------------------------------------------------------------

export async function receiveEdrHeartbeat(c: Context, access: Access, db: Sql, now: () => Date) {
  try {
    const actor = await authenticateTelemetryActor(c, access, db, 'edr.heartbeat');
    const mime = parseMime(c);
    const coding = parseEncoding(c);
    if (mime !== 'application/json' || coding !== 'identity') {
      return c.json({ message: 'Send uncompressed application/json for EDR heartbeats.' }, 415);
    }

    const text = await readBoundedText(
      c,
      HEARTBEAT_MAX_BYTES,
      false,
      'Invalid EDR heartbeat JSON.'
    );

    let rawJson: unknown;
    try {
      rawJson = JSON.parse(text);
    } catch {
      return c.json({ message: 'Malformed JSON body.' }, 400);
    }

    const parsed = edrHeartbeatInputSchema.safeParse(rawJson);
    if (!parsed.success) {
      return c.json({ message: 'Invalid EDR heartbeat fields.' }, 400);
    }

    const at = now();
    const signal = c.req.raw.signal;
    const output = await db.begin('read write', async (tx) => {
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      await tx`select set_config('statement_timeout', ${String(INVOKE_TIMEOUT_MS)}, true)`;
      await assertLiveTokenGrant(tx, actor, at);
      const res = await recordEdrHeartbeat(tx, parsed.data, at, { pinCollector: actor.collector });
      await writeAudit(tx, {
        actor,
        capability: 'edr.heartbeat',
        args: auditArgs(
          redact({
            transport: 'http',
            sensor_key: res.sensor_key,
            producer: parsed.data.producer,
            status: res.status,
          })
        ),
        outcome: 'ok',
        errorCode: null,
      });
      if (signal.aborted) throw new PanoptesError('internal', 'Request aborted.');
      return res;
    });

    return c.json(output, 200);
  } catch (error) {
    return handleTelemetryError(c, error, 'Limit EDR heartbeat payloads to 64 KiB.');
  }
}
