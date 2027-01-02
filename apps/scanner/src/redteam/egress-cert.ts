// Ephemeral X.509 issuer for the red-team egress proxy. One in-memory authority exists per job;
// it mints short-lived leaf certificates so the proxy can terminate TLS for a third-party tool and
// apply the same admission checks to HTTPS requests. The CA key never leaves this module.

import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';

export interface EgressAuthority {
  readonly certPem: string;
  issue(host: string): { keyPem: string; certPem: string };
}

const CA_COMMON_NAME = 'Panoptes red-team egress (ephemeral)';
const BACKDATE_MS = 5 * 60 * 1000;
const LIFETIME_MS = 24 * 60 * 60 * 1000;
const MAX_CACHED_LEAVES = 256;
const MAX_HOST_CHARS = 253;
const MAX_LABEL_CHARS = 63;
const MAX_COMMON_NAME_CHARS = 64;
const INVALID_HOST = 'egress certificate host is invalid';

const OID_ECDSA_SHA256 = '1.2.840.10045.4.3.2';
const OID_COMMON_NAME = '2.5.4.3';
const OID_SUBJECT_KEY_ID = '2.5.29.14';
const OID_KEY_USAGE = '2.5.29.15';
const OID_SUBJECT_ALT_NAME = '2.5.29.17';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_AUTHORITY_KEY_ID = '2.5.29.35';
const OID_EXT_KEY_USAGE = '2.5.29.37';
const OID_SERVER_AUTH = '1.3.6.1.5.5.7.3.1';

const TAG_BOOLEAN = 0x01;
const TAG_INTEGER = 0x02;
const TAG_BIT_STRING = 0x03;
const TAG_OCTET_STRING = 0x04;
const TAG_OID = 0x06;
const TAG_UTF8_STRING = 0x0c;
const TAG_UTC_TIME = 0x17;
const TAG_GENERALIZED_TIME = 0x18;
const TAG_SEQUENCE = 0x30;
const TAG_SET = 0x31;
const TAG_CONTEXT_0 = 0xa0;
const TAG_CONTEXT_3 = 0xa3;
const TAG_KEY_IDENTIFIER = 0x80;
const TAG_DNS_NAME = 0x82;
const TAG_IP_ADDRESS = 0x87;

// keyUsage is a named BIT STRING: the first content byte is the count of unused trailing bits.
const KEY_USAGE_DIGITAL_SIGNATURE = Buffer.from([0x07, 0x80]);
const KEY_USAGE_KEY_CERT_SIGN = Buffer.from([0x02, 0x04]);

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function der(tag: number, ...parts: readonly Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function derOid(dotted: string): Buffer {
  const arcs = dotted.split('.').map(Number);
  const bytes: number[] = [(arcs[0] ?? 0) * 40 + (arcs[1] ?? 0)];
  for (const arc of arcs.slice(2)) {
    const groups = [arc % 128];
    for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) {
      groups.unshift(0x80 | (rest % 128));
    }
    bytes.push(...groups);
  }
  return der(TAG_OID, Buffer.from(bytes));
}

function derTime(date: Date): Buffer {
  const pad = (value: number): string => String(value).padStart(2, '0');
  const year = date.getUTCFullYear();
  const rest = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(
    date.getUTCMinutes()
  )}${pad(date.getUTCSeconds())}Z`;
  // RFC 5280 requires UTCTime through 2049 and GeneralizedTime from 2050.
  if (year >= 1950 && year < 2050) {
    return der(TAG_UTC_TIME, Buffer.from(`${pad(year % 100)}${rest}`, 'ascii'));
  }
  return der(TAG_GENERALIZED_TIME, Buffer.from(`${String(year).padStart(4, '0')}${rest}`, 'ascii'));
}

function derName(commonName: string): Buffer {
  return der(
    TAG_SEQUENCE,
    der(
      TAG_SET,
      der(TAG_SEQUENCE, derOid(OID_COMMON_NAME), der(TAG_UTF8_STRING, Buffer.from(commonName)))
    )
  );
}

function derExtension(oid: string, critical: boolean, value: Buffer): Buffer {
  return der(
    TAG_SEQUENCE,
    derOid(oid),
    ...(critical ? [der(TAG_BOOLEAN, Buffer.from([0xff]))] : []),
    der(TAG_OCTET_STRING, value)
  );
}

/** Random 16-byte serial whose first byte is 0x40-0x7f: always positive and minimally encoded. */
function derSerial(): Buffer {
  const serial = randomBytes(16);
  serial[0] = 0x40 | ((serial[0] ?? 0) & 0x3f);
  return der(TAG_INTEGER, serial);
}

function keyIdentifier(spki: Buffer): Buffer {
  // RFC 7093 method 1: the leftmost 160 bits of a SHA-256 hash.
  return createHash('sha256').update(spki).digest().subarray(0, 20);
}

function pem(label: string, body: Buffer): string {
  const lines = body.toString('base64').match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

interface KeyPair {
  readonly privateKey: KeyObject;
  readonly spki: Buffer;
}

function newKeyPair(): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { privateKey, spki: publicKey.export({ type: 'spki', format: 'der' }) };
}

function signCertificate(
  fields: {
    readonly issuer: Buffer;
    readonly subject: Buffer;
    readonly validity: Buffer;
    readonly spki: Buffer;
    readonly extensions: readonly Buffer[];
  },
  signer: KeyObject
): string {
  // ecdsa-with-SHA256 carries no parameters, not even NULL.
  const algorithm = der(TAG_SEQUENCE, derOid(OID_ECDSA_SHA256));
  const tbs = der(
    TAG_SEQUENCE,
    der(TAG_CONTEXT_0, der(TAG_INTEGER, Buffer.from([0x02]))),
    derSerial(),
    algorithm,
    fields.issuer,
    fields.validity,
    fields.subject,
    fields.spki,
    der(TAG_CONTEXT_3, der(TAG_SEQUENCE, ...fields.extensions))
  );
  const signature = sign('sha256', tbs, { key: signer, dsaEncoding: 'der' });
  return pem(
    'CERTIFICATE',
    der(TAG_SEQUENCE, tbs, algorithm, der(TAG_BIT_STRING, Buffer.from([0x00]), signature))
  );
}

function ipv4Bytes(text: string): Buffer {
  return Buffer.from(text.split('.').map(Number));
}

/** Expands an IPv6 literal that `isIP` has already accepted into its 16 network-order bytes. */
function ipv6Bytes(text: string): Buffer {
  const groupsOf = (part: string): number[] => {
    const groups: number[] = [];
    if (part === '') return groups;
    for (const item of part.split(':')) {
      if (item.includes('.')) {
        const octets = ipv4Bytes(item);
        groups.push(octets.readUInt16BE(0), octets.readUInt16BE(2));
      } else {
        groups.push(Number.parseInt(item, 16));
      }
    }
    return groups;
  };
  const gap = text.indexOf('::');
  const head = groupsOf(gap < 0 ? text : text.slice(0, gap));
  const tail = gap < 0 ? [] : groupsOf(text.slice(gap + 2));
  const fill = 8 - head.length - tail.length;
  if (fill < 0 || (gap < 0 && fill !== 0)) throw new Error(INVALID_HOST);
  const groups = [...head, ...new Array<number>(fill).fill(0), ...tail];
  const bytes = Buffer.alloc(16);
  for (const [index, group] of groups.entries()) {
    if (!Number.isInteger(group) || group < 0 || group > 0xffff) throw new Error(INVALID_HOST);
    bytes.writeUInt16BE(group, index * 2);
  }
  return bytes;
}

interface LeafSubject {
  /** Cache key: equal for every spelling of the same host. */
  readonly key: string;
  readonly commonName: string;
  /** One encoded GeneralName for the subjectAltName extension. */
  readonly altName: Buffer;
}

function leafSubject(host: string): LeafSubject {
  // The length gate runs first so the checks below stay linear in a bounded input.
  if (typeof host !== 'string' || host.length === 0 || host.length > MAX_HOST_CHARS + 2) {
    throw new Error(INVALID_HOST);
  }
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    unbracketed.length === 0 ||
    unbracketed.length > MAX_HOST_CHARS ||
    !/^[A-Za-z0-9.:-]+$/.test(unbracketed)
  ) {
    throw new Error(INVALID_HOST);
  }
  const lower = unbracketed.toLowerCase();
  const family = isIP(lower);
  if (family === 6) {
    const bytes = ipv6Bytes(lower);
    return {
      key: `ip6:${bytes.toString('hex')}`,
      commonName: lower.slice(0, MAX_COMMON_NAME_CHARS),
      altName: der(TAG_IP_ADDRESS, bytes),
    };
  }
  // A colon is only meaningful inside an IPv6 literal, and brackets only around one.
  if (lower.includes(':') || unbracketed !== host) throw new Error(INVALID_HOST);
  if (family === 4) {
    return {
      key: `ip4:${lower}`,
      commonName: lower,
      altName: der(TAG_IP_ADDRESS, ipv4Bytes(lower)),
    };
  }
  const name = lower.endsWith('.') ? lower.slice(0, -1) : lower;
  for (const label of name.split('.')) {
    if (label.length === 0 || label.length > MAX_LABEL_CHARS) throw new Error(INVALID_HOST);
  }
  return {
    key: `dns:${name}`,
    commonName: name.slice(0, MAX_COMMON_NAME_CHARS),
    altName: der(TAG_DNS_NAME, Buffer.from(name, 'ascii')),
  };
}

/**
 * Creates the per-job interception authority. The CA can only sign end-entity certificates
 * (pathLen 0), lives for 24 hours, and every leaf shares its validity window so no leaf outlives it.
 */
export function createEgressAuthority(now: () => Date = () => new Date()): EgressAuthority {
  const created = now().getTime();
  const validity = der(
    TAG_SEQUENCE,
    derTime(new Date(created - BACKDATE_MS)),
    derTime(new Date(created + LIFETIME_MS))
  );
  const ca = newKeyPair();
  // The exact subject bytes are reused as every leaf's issuer so the chain matches byte for byte.
  const caName = derName(CA_COMMON_NAME);
  const caKeyId = keyIdentifier(ca.spki);
  const certPem = signCertificate(
    {
      issuer: caName,
      subject: caName,
      validity,
      spki: ca.spki,
      extensions: [
        derExtension(
          OID_BASIC_CONSTRAINTS,
          true,
          der(
            TAG_SEQUENCE,
            der(TAG_BOOLEAN, Buffer.from([0xff])),
            der(TAG_INTEGER, Buffer.from([0x00]))
          )
        ),
        derExtension(OID_KEY_USAGE, true, der(TAG_BIT_STRING, KEY_USAGE_KEY_CERT_SIGN)),
        derExtension(OID_SUBJECT_KEY_ID, false, der(TAG_OCTET_STRING, caKeyId)),
      ],
    },
    ca.privateKey
  );
  const authorityKeyId = derExtension(
    OID_AUTHORITY_KEY_ID,
    false,
    der(TAG_SEQUENCE, der(TAG_KEY_IDENTIFIER, caKeyId))
  );
  const leaves = new Map<string, { keyPem: string; certPem: string }>();

  return {
    certPem,
    issue(host: string): { keyPem: string; certPem: string } {
      const subject = leafSubject(host);
      const cached = leaves.get(subject.key);
      if (cached !== undefined) {
        // Re-insert so the Map's iteration order doubles as least-recently-used order.
        leaves.delete(subject.key);
        leaves.set(subject.key, cached);
        return { ...cached };
      }
      const leaf = newKeyPair();
      const issued = {
        keyPem: leaf.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        certPem: signCertificate(
          {
            issuer: caName,
            subject: derName(subject.commonName),
            validity,
            spki: leaf.spki,
            extensions: [
              // CA:FALSE is the DEFAULT, so DER encodes it as an empty SEQUENCE.
              derExtension(OID_BASIC_CONSTRAINTS, true, der(TAG_SEQUENCE)),
              derExtension(OID_KEY_USAGE, true, der(TAG_BIT_STRING, KEY_USAGE_DIGITAL_SIGNATURE)),
              derExtension(OID_EXT_KEY_USAGE, false, der(TAG_SEQUENCE, derOid(OID_SERVER_AUTH))),
              derExtension(OID_SUBJECT_ALT_NAME, false, der(TAG_SEQUENCE, subject.altName)),
              derExtension(
                OID_SUBJECT_KEY_ID,
                false,
                der(TAG_OCTET_STRING, keyIdentifier(leaf.spki))
              ),
              authorityKeyId,
            ],
          },
          ca.privateKey
        ),
      };
      if (leaves.size >= MAX_CACHED_LEAVES) {
        const oldest = leaves.keys().next();
        if (oldest.done !== true) leaves.delete(oldest.value);
      }
      leaves.set(subject.key, issued);
      return { ...issued };
    },
  };
}
