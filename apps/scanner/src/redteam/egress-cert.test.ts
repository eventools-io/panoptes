import { X509Certificate, createPrivateKey } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { describe, expect, it } from 'vitest';
import { createEgressAuthority } from './egress-cert.js';

const NOW = new Date('2027-01-01T12:00:00.000Z');
const fixedNow = (): Date => NOW;

// Exact DER of the extensions that bound what each certificate may do. Each is
// SEQUENCE { OID, BOOLEAN TRUE (critical), OCTET STRING { value } }.
const CA_BASIC_CONSTRAINTS = '3012 0603551d13 0101ff 0408 3006 0101ff 020100'; // CA:TRUE, pathLen 0
const LEAF_BASIC_CONSTRAINTS = '300c 0603551d13 0101ff 0402 3000'; // CA:FALSE
const KEY_USAGE_CERT_SIGN = '300e 0603551d0f 0101ff 0404 03020204'; // keyCertSign only
const KEY_USAGE_SIGNATURE = '300e 0603551d0f 0101ff 0404 03020780'; // digitalSignature only

function hasDer(certificate: X509Certificate, spacedHex: string): boolean {
  return certificate.raw.includes(Buffer.from(spacedHex.replaceAll(' ', ''), 'hex'));
}

describe('egress certificate authority', () => {
  it('creates a constrained, short-lived certificate authority', () => {
    const authority = createEgressAuthority(fixedNow);
    const ca = new X509Certificate(authority.certPem);

    expect(ca.ca).toBe(true);
    expect(ca.subject).toBe('CN=Panoptes red-team egress (ephemeral)');
    expect(ca.issuer).toBe(ca.subject);
    expect(ca.checkIssued(ca)).toBe(true);
    expect(ca.verify(ca.publicKey)).toBe(true);
    expect(ca.publicKey.asymmetricKeyType).toBe('ec');
    expect(ca.publicKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1');
    expect(new Date(ca.validFrom).toISOString()).toBe('2027-01-01T11:55:00.000Z');
    expect(new Date(ca.validTo).toISOString()).toBe('2027-01-02T12:00:00.000Z');
    // keyCertSign only: the authority cannot be used as a TLS server or client itself.
    expect(ca.keyUsage).toBeUndefined();
    // 16 random bytes with a positive, minimally encoded first byte.
    expect(ca.serialNumber).toMatch(/^[4-7][0-9A-F]{31}$/);
    expect(hasDer(ca, CA_BASIC_CONSTRAINTS)).toBe(true);
    expect(hasDer(ca, KEY_USAGE_CERT_SIGN)).toBe(true);
    expect(hasDer(ca, KEY_USAGE_SIGNATURE)).toBe(false);
  });

  it('issues a DNS leaf that chains to the authority', () => {
    const authority = createEgressAuthority(fixedNow);
    const ca = new X509Certificate(authority.certPem);
    const issued = authority.issue('Example.Test');
    const leaf = new X509Certificate(issued.certPem);

    expect(leaf.checkIssued(ca)).toBe(true);
    expect(leaf.verify(ca.publicKey)).toBe(true);
    expect(leaf.ca).toBe(false);
    expect(leaf.subject).toBe('CN=example.test');
    expect(leaf.issuer).toBe(ca.subject);
    expect(leaf.subjectAltName).toBe('DNS:example.test');
    expect(leaf.checkHost('example.test')).toBe('example.test');
    expect(leaf.checkHost('other.test')).toBeUndefined();
    expect(leaf.checkHost('sub.example.test')).toBeUndefined();
    expect(leaf.keyUsage).toEqual(['1.3.6.1.5.5.7.3.1']);
    expect(leaf.validFrom).toBe(ca.validFrom);
    expect(leaf.validTo).toBe(ca.validTo);
    expect(leaf.serialNumber).toMatch(/^[4-7][0-9A-F]{31}$/);
    expect(leaf.serialNumber).not.toBe(ca.serialNumber);
    expect(leaf.checkPrivateKey(createPrivateKey(issued.keyPem))).toBe(true);
    expect(hasDer(leaf, LEAF_BASIC_CONSTRAINTS)).toBe(true);
    expect(hasDer(leaf, KEY_USAGE_SIGNATURE)).toBe(true);
    expect(hasDer(leaf, KEY_USAGE_CERT_SIGN)).toBe(false);
    expect(hasDer(leaf, CA_BASIC_CONSTRAINTS)).toBe(false);
  });

  it('issues IP leaves with iPAddress names for IPv4 and IPv6 literals', () => {
    const authority = createEgressAuthority(fixedNow);
    const ca = new X509Certificate(authority.certPem);

    const v4 = new X509Certificate(authority.issue('127.0.0.1').certPem);
    expect(v4.checkIssued(ca)).toBe(true);
    expect(v4.subjectAltName).toBe('IP Address:127.0.0.1');
    expect(v4.checkIP('127.0.0.1')).toBe('127.0.0.1');
    expect(v4.checkIP('127.0.0.2')).toBeUndefined();
    expect(v4.checkHost('localhost')).toBeUndefined();

    const bracketed = authority.issue('[::1]');
    const v6 = new X509Certificate(bracketed.certPem);
    expect(v6.checkIssued(ca)).toBe(true);
    expect(v6.checkIP('::1')).toBe('::1');
    expect(v6.checkIP('::2')).toBeUndefined();
    // Every spelling of one address shares a cache entry.
    expect(authority.issue('::1').certPem).toBe(bracketed.certPem);
    expect(authority.issue('0:0:0:0:0:0:0:1').certPem).toBe(bracketed.certPem);

    const mixed = new X509Certificate(authority.issue('2001:db8::10:192.0.2.7').certPem);
    expect(mixed.checkIP('2001:db8::10:c000:207')).toBe('2001:db8::10:c000:207');
    const full = new X509Certificate(authority.issue('2001:DB8:0:1:2:3:4:5').certPem);
    expect(full.checkIP('2001:db8:0:1:2:3:4:5')).toBe('2001:db8:0:1:2:3:4:5');
  });

  it('reuses one leaf per normalized host and distinct leaves otherwise', () => {
    const authority = createEgressAuthority(fixedNow);
    const first = authority.issue('example.test');

    expect(authority.issue('example.test')).toEqual(first);
    expect(authority.issue('EXAMPLE.test.')).toEqual(first);
    const other = authority.issue('other.example.test');
    expect(other.certPem).not.toBe(first.certPem);
    expect(other.keyPem).not.toBe(first.keyPem);
    expect(new X509Certificate(other.certPem).serialNumber).not.toBe(
      new X509Certificate(first.certPem).serialNumber
    );
    // A caller mutating its copy cannot poison the cache.
    first.certPem = 'tampered';
    expect(authority.issue('example.test').certPem).not.toBe('tampered');
  });

  it('bounds the leaf cache and evicts the least recently used host', () => {
    const authority = createEgressAuthority(fixedNow);
    const kept = authority.issue('kept.example.test').certPem;
    const evicted = authority.issue('evicted.example.test').certPem;
    for (let index = 0; index < 254; index += 1) authority.issue(`h${index}.example.test`);
    // Touch one entry so the other becomes the oldest, then overflow the 256-entry cache by one.
    expect(authority.issue('kept.example.test').certPem).toBe(kept);
    authority.issue('overflow.example.test');

    expect(authority.issue('kept.example.test').certPem).toBe(kept);
    expect(authority.issue('evicted.example.test').certPem).not.toBe(evicted);
  });

  it('gives separate authorities unrelated keys', () => {
    const one = createEgressAuthority(fixedNow);
    const two = createEgressAuthority(fixedNow);
    const leaf = new X509Certificate(one.issue('example.test').certPem);

    expect(one.certPem).not.toBe(two.certPem);
    expect(leaf.verify(new X509Certificate(two.certPem).publicKey)).toBe(false);
    expect(leaf.checkIssued(new X509Certificate(two.certPem))).toBe(false);
  });

  it('truncates an over-long common name while keeping the full name in the SAN', () => {
    const authority = createEgressAuthority(fixedNow);
    const host = `${'a'.repeat(60)}.${'b'.repeat(60)}.example.test`;
    const leaf = new X509Certificate(authority.issue(host).certPem);

    expect(leaf.subject).toBe(`CN=${host.slice(0, 64)}`);
    expect(leaf.checkHost(host)).toBe(host);
  });

  it('switches to GeneralizedTime for dates from 2050', () => {
    const authority = createEgressAuthority(() => new Date('2049-12-31T23:30:00.000Z'));
    const ca = new X509Certificate(authority.certPem);

    expect(new Date(ca.validFrom).toISOString()).toBe('2049-12-31T23:25:00.000Z');
    expect(new Date(ca.validTo).toISOString()).toBe('2050-01-01T23:30:00.000Z');
    expect(new X509Certificate(authority.issue('example.test').certPem).checkIssued(ca)).toBe(true);
  });

  it('rejects hosts it cannot safely name with a fixed message', () => {
    const authority = createEgressAuthority(fixedNow);
    const bad = [
      '',
      '[]',
      '*.example.test',
      'exa mple.test',
      'example.test/path',
      'user@example.test',
      'example_host.test',
      'example.test:443',
      '[example.test]',
      '[127.0.0.1]',
      '[::1',
      '::1]',
      '::1%lo0',
      '1:2:3:4:5:6:7:8:9',
      'a..example.test',
      '.example.test',
      `${'a'.repeat(64)}.example.test`,
      `${'a.'.repeat(127)}a`,
      'ex\u00e4mple.test',
      'example.test\n',
      'a'.repeat(100_000),
    ];
    for (const host of bad) {
      expect(() => authority.issue(host), JSON.stringify(host.slice(0, 40))).toThrow(
        /^egress certificate host is invalid$/
      );
    }
    // 253 characters is the longest accepted name.
    const longest = `${'a.'.repeat(126)}a`;
    expect(longest).toHaveLength(253);
    expect(() => authority.issue(longest)).not.toThrow();
  });

  it('completes an authorized TLS handshake against a server using an issued leaf', async () => {
    const authority = createEgressAuthority();
    const leaf = authority.issue('example.test');
    const server = tls.createServer({ key: leaf.keyPem, cert: leaf.certPem }, (socket) => {
      socket.end('hello');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const result = await new Promise<{ authorized: boolean; issuer: string; body: string }>(
        (resolve, reject) => {
          let body = '';
          let authorized = false;
          let issuer = '';
          const socket = tls.connect(
            { host: '127.0.0.1', port, ca: authority.certPem, servername: 'example.test' },
            () => {
              authorized = socket.authorized;
              issuer = socket.getPeerX509Certificate()?.issuer ?? '';
            }
          );
          socket.setEncoding('utf8');
          socket.on('data', (chunk: string) => (body += chunk));
          socket.on('end', () => resolve({ authorized, issuer, body }));
          socket.on('error', reject);
        }
      );
      expect(result).toEqual({
        authorized: true,
        issuer: 'CN=Panoptes red-team egress (ephemeral)',
        body: 'hello',
      });

      // The same server is rejected for another name and by a client that trusts a different CA.
      const failure = async (options: tls.ConnectionOptions): Promise<string> =>
        new Promise((resolve) => {
          const socket = tls.connect({ host: '127.0.0.1', port, ...options }, () => {
            socket.destroy();
            resolve('connected');
          });
          socket.on('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'));
        });
      expect(await failure({ ca: authority.certPem, servername: 'other.test' })).toBe(
        'ERR_TLS_CERT_ALTNAME_INVALID'
      );
      expect(
        await failure({ ca: createEgressAuthority().certPem, servername: 'example.test' })
      ).not.toBe('connected');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }, 60_000);
});
