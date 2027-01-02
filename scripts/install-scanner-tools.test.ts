import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  SCANNER_TEMPLATE_SNAPSHOTS,
  SCANNER_TOOLS,
  assertSafeReleaseUrl,
  assertSafeSourceArchiveUrl,
  buildReleaseApiUrl,
  buildSourceArchiveUrl,
  extractTemplateSnapshot,
  fetchReleaseMetadata,
  fetchToolRelease,
  fetchWithRetry,
  installAllScannerTools,
  installTemplateSnapshot,
  listTarEntries,
  normalizeArch,
  parseApiDigest,
  parseChecksumFile,
  resolveSnapshotPin,
  resolveToolVersion,
  safeArchivePath,
  selectReleaseAsset,
  verifyBufferSha256,
  type TemplateSnapshotSpec,
} from './install-scanner-tools.mjs';
import { SCANNER_TEMPLATE_NOTICE_PROVENANCE } from './scanner-notices-data.mjs';

describe('install-scanner-tools', () => {
  it('defines all 10 permissively licensed scanner engines', () => {
    expect(SCANNER_TOOLS.map((t) => t.name)).toEqual([
      'opengrep',
      'gitleaks',
      'kingfisher',
      'trivy',
      'syft',
      'osv-scanner',
      'zizmor',
      'actionlint',
      'nuclei',
      'katana',
    ]);
    for (const tool of SCANNER_TOOLS) {
      expect(['MIT', 'Apache-2.0', 'LGPL-2.1']).toContain(tool.license);
    }
  });

  it('normalizes architectures and rejects unsupported targets', () => {
    expect(normalizeArch('amd64')).toBe('amd64');
    expect(normalizeArch('x86_64')).toBe('amd64');
    expect(normalizeArch('arm64')).toBe('arm64');
    expect(normalizeArch('aarch64')).toBe('arm64');
    expect(() => normalizeArch('mips')).toThrow(/Unsupported target architecture/);
  });

  it('defaults every tool to latest and validates explicit version overrides', () => {
    const trivy = SCANNER_TOOLS.find((t) => t.name === 'trivy')!;
    expect(resolveToolVersion(trivy, {})).toBe('latest');
    expect(resolveToolVersion(trivy, { TRIVY_VERSION: 'v0.77.0' })).toBe('v0.77.0');
    expect(buildReleaseApiUrl(trivy.repo, 'latest')).toBe(
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest'
    );
    expect(buildReleaseApiUrl(trivy.repo, 'v0.77.0')).toBe(
      'https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.77.0'
    );
    expect(() => resolveToolVersion(trivy, { TRIVY_VERSION: '../bad' })).toThrow(
      /Invalid version override/
    );
  });

  it('matches exact amd64 and arm64 assets for all 10 upstream naming conventions', () => {
    const sampleAssets: Record<string, { amd64: string; arm64: string; noise: string[] }> = {
      opengrep: {
        amd64: 'opengrep_linux_x86',
        arm64: 'opengrep_linux_aarch64',
        noise: ['opengrep_linux_x86.cert', 'opengrep_osx_arm64'],
      },
      gitleaks: {
        amd64: 'gitleaks_8.30.1_linux_x64.tar.gz',
        arm64: 'gitleaks_8.30.1_linux_arm64.tar.gz',
        noise: ['gitleaks_8.30.1_linux_armv7.tar.gz', 'gitleaks_8.30.1_checksums.txt'],
      },
      kingfisher: {
        amd64: 'kingfisher-linux-x64.tgz',
        arm64: 'kingfisher-linux-arm64.tgz',
        noise: ['kingfisher-darwin-arm64.tgz'],
      },
      trivy: {
        amd64: 'trivy_0.77.0_Linux-64bit.tar.gz',
        arm64: 'trivy_0.77.0_Linux-ARM64.tar.gz',
        noise: ['trivy_0.77.0_Linux-64bit.tar.gz.sigstore.json', 'trivy_0.77.0_Linux-ARM.tar.gz'],
      },
      syft: {
        amd64: 'syft_1.58.0_linux_amd64.tar.gz',
        arm64: 'syft_1.58.0_linux_arm64.tar.gz',
        noise: ['syft_1.58.0_linux_s390x.tar.gz'],
      },
      'osv-scanner': {
        amd64: 'osv-scanner_linux_amd64',
        arm64: 'osv-scanner_linux_arm64',
        noise: ['osv-scanner_SHA256SUMS'],
      },
      zizmor: {
        amd64: 'zizmor-x86_64-unknown-linux-gnu.tar.gz',
        arm64: 'zizmor-aarch64-unknown-linux-gnu.tar.gz',
        noise: ['zizmor-aarch64-apple-darwin.tar.gz'],
      },
      actionlint: {
        amd64: 'actionlint_1.7.12_linux_amd64.tar.gz',
        arm64: 'actionlint_1.7.12_linux_arm64.tar.gz',
        noise: ['actionlint_1.7.12_linux_386.tar.gz'],
      },
      nuclei: {
        amd64: 'nuclei_3.11.1_linux_amd64.zip',
        arm64: 'nuclei_3.11.1_linux_arm64.zip',
        noise: ['nuclei_3.11.1_linux_arm.zip'],
      },
      katana: {
        amd64: 'katana_1.9.0_linux_amd64.zip',
        arm64: 'katana_1.9.0_linux_arm64.zip',
        noise: [
          'katana_1.9.0_linux_386.zip',
          'katana_1.9.0_linux_s390x.zip',
          'katana_1.9.0_macOS_arm64.zip',
          'katana_1.9.0_windows_amd64.zip',
          'katana-1.9.0-checksums.txt',
        ],
      },
    };
    expect(Object.keys(sampleAssets)).toEqual(SCANNER_TOOLS.map((tool) => tool.name));

    for (const tool of SCANNER_TOOLS) {
      const sample = sampleAssets[tool.name]!;
      const assets = [sample.amd64, sample.arm64, ...sample.noise].map((name) => ({
        name,
        browser_download_url: `https://github.com/${tool.repo}/releases/download/v1.0.0/${name}`,
      }));
      expect(selectReleaseAsset(tool, assets, 'amd64').name).toBe(sample.amd64);
      expect(selectReleaseAsset(tool, assets, 'arm64').name).toBe(sample.arm64);
    }
  });

  it('verifies SHA-256 digests, checksum files, and download URL allowlists', () => {
    const payload = Buffer.from('panoptes-scanner-binary');
    const digest = createHash('sha256').update(payload).digest('hex');

    expect(parseApiDigest(`sha256:${digest.toUpperCase()}`)).toBe(digest);
    expect(parseApiDigest('md5:1234')).toBeNull();
    expect(verifyBufferSha256(payload, digest, 'demo')).toBe(digest);
    expect(() => verifyBufferSha256(payload, '0'.repeat(64), 'demo')).toThrow(/SHA-256 mismatch/);

    const checksumText = [
      `${'a'.repeat(64)}  other.tar.gz`,
      `${digest}  *tool_1.0.0_linux_amd64.tar.gz`,
    ].join('\n');
    expect(parseChecksumFile(checksumText, 'tool_1.0.0_linux_amd64.tar.gz')).toBe(digest);
    expect(parseChecksumFile(checksumText, 'missing.tar.gz')).toBeNull();

    expect(
      assertSafeReleaseUrl('https://github.com/org/repo/releases/download/v1/a.tgz')
    ).toContain('https://github.com/');
    expect(() => assertSafeReleaseUrl('http://github.com/org/repo/a.tgz')).toThrow(/Refusing/);
    expect(() => assertSafeReleaseUrl('https://evil.example/a.tgz')).toThrow(/Refusing/);
  });

  it('falls back to unauthenticated public fetch when an org enforces an IP allow list on GITHUB_TOKEN', async () => {
    const seenAuth: boolean[] = [];
    const fakeFetch = ((_input: string | URL | Request, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === 'authorization');
      seenAuth.push(hasAuth);
      if (hasAuth) {
        return Promise.resolve({
          ok: false,
          status: 403,
          text: () =>
            Promise.resolve(
              '{"message":"Although you appear to have the correct authorization credentials, the `aquasecurity` organization has an IP allow list enabled"}'
            ),
        } as Response);
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        text: () => Promise.resolve('{"tag_name":"v0.77.0"}'),
      } as Response);
    }) as typeof fetch;

    const resp = await fetchWithRetry(
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest',
      { headers: { authorization: 'Bearer ghs_fake', 'user-agent': 'panoptes-test' } },
      3,
      fakeFetch
    );
    expect(resp.ok).toBe(true);
    expect(seenAuth).toEqual([true, false]);
  });

  it('validates redirect targets manually against allowed GitHub hosts and strips Authorization across hosts', async () => {
    const visited: Array<{ url: string; hasAuth: boolean; redirect: string | undefined }> = [];
    const safeRedirectFetch = ((input: string | URL | Request, init?: RequestInit) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      visited.push({
        url,
        hasAuth: Object.keys(headers).some((k) => k.toLowerCase() === 'authorization'),
        redirect: init?.redirect,
      });
      if (url.startsWith('https://github.com/')) {
        return Promise.resolve({
          ok: false,
          status: 302,
          headers: new Headers({
            location:
              'https://objects.githubusercontent.com/github-production-release-asset/bin.tgz',
          }),
        } as Response);
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers(),
      } as Response);
    }) as typeof fetch;

    const okResp = await fetchWithRetry(
      'https://github.com/org/repo/releases/download/v1/bin.tgz',
      { headers: { authorization: 'Bearer ghs_secret', 'user-agent': 'panoptes-test' } },
      2,
      safeRedirectFetch
    );
    expect(okResp.ok).toBe(true);
    expect(visited).toEqual([
      {
        url: 'https://github.com/org/repo/releases/download/v1/bin.tgz',
        hasAuth: true,
        redirect: 'manual',
      },
      {
        url: 'https://objects.githubusercontent.com/github-production-release-asset/bin.tgz',
        hasAuth: false,
        redirect: 'manual',
      },
    ]);

    const evilRedirectFetch = (() =>
      Promise.resolve({
        ok: false,
        status: 302,
        headers: new Headers({ location: 'https://evil.example/payload.tgz' }),
      } as Response)) as unknown as typeof fetch;

    await expect(
      fetchWithRetry(
        'https://github.com/org/repo/releases/download/v1/bin.tgz',
        { headers: { 'user-agent': 'panoptes-test' } },
        2,
        evilRedirectFetch
      )
    ).rejects.toThrow(/Refusing download URL outside GitHub release hosts/);

    const downgradeRedirectFetch = (() =>
      Promise.resolve({
        ok: false,
        status: 302,
        headers: new Headers({ location: 'http://objects.githubusercontent.com/bin.tgz' }),
      } as Response)) as unknown as typeof fetch;

    await expect(
      fetchWithRetry(
        'https://github.com/org/repo/releases/download/v1/bin.tgz',
        { headers: { 'user-agent': 'panoptes-test' } },
        2,
        downgradeRedirectFetch
      )
    ).rejects.toThrow(/Refusing download URL outside GitHub release hosts/);
  });

  it('falls back to github.com web release endpoints when api.github.com returns HTTP 403 rate limit', async () => {
    const calls: string[] = [];
    const fakeFetch = ((input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(url);
      if (url === 'https://api.github.com/repos/aquasecurity/trivy/releases/latest') {
        return Promise.resolve(
          new Response('{"message":"API rate limit exceeded"}', { status: 403 })
        );
      }
      if (url === 'https://github.com/aquasecurity/trivy/releases/latest') {
        return Promise.resolve(
          new Response('', {
            status: 302,
            headers: { location: 'https://github.com/aquasecurity/trivy/releases/tag/v0.77.0' },
          })
        );
      }
      if (url === 'https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.77.0') {
        return Promise.resolve(
          new Response(
            `<ul>
              <li><a href="/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz">bin</a></li>
              <li><a href="/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_checksums.txt">sums</a></li>
            </ul>`,
            { status: 200 }
          )
        );
      }
      return Promise.reject(new Error(`Unexpected URL: ${url}`));
    }) as typeof fetch;

    const release = await fetchReleaseMetadata(
      'aquasecurity/trivy',
      'latest',
      { authorization: 'Bearer test-token' },
      { 'user-agent': 'panoptes-test' },
      fakeFetch
    );
    expect(release.tag_name).toBe('v0.77.0');
    expect(release.assets.map((a) => a.name)).toEqual([
      'trivy_0.77.0_Linux-64bit.tar.gz',
      'trivy_0.77.0_checksums.txt',
    ]);
    expect(release.assets[0]?.browser_download_url).toBe(
      'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz'
    );
    expect(calls).toEqual([
      'https://api.github.com/repos/aquasecurity/trivy/releases/latest',
      'https://github.com/aquasecurity/trivy/releases/latest',
      'https://github.com/aquasecurity/trivy/releases/expanded_assets/v0.77.0',
    ]);
  });
});

describe('choosing the release of a scanner', () => {
  const nuclei = SCANNER_TOOLS.find((t) => t.name === 'nuclei')!;
  const api = 'https://api.github.com/repos/projectdiscovery/nuclei/releases';
  const latestUrl = `${api}/latest`;
  const listUrl = `${api}?per_page=30`;
  const now = Date.parse('2026-06-10T12:00:00Z');
  const anHourAgo = '2026-06-10T11:00:00Z';
  const aWeekAgo = '2026-06-03T12:00:00Z';

  interface Release {
    tag_name: string;
    published_at: string;
    draft: boolean;
    prerelease: boolean;
    assets: Array<{ name: string; state: string; browser_download_url: string }>;
  }

  function release(
    tag: string,
    files: string[] = ['linux_amd64', 'linux_arm64'],
    extra: Partial<Release> = {}
  ): Release {
    return {
      tag_name: tag,
      published_at: aWeekAgo,
      draft: false,
      prerelease: false,
      assets: files.map((file) => {
        const name = `nuclei_${tag.slice(1)}_${file}.zip`;
        return {
          name,
          state: 'uploaded',
          browser_download_url: `https://github.com/projectdiscovery/nuclei/releases/download/${tag}/${name}`,
        };
      }),
      ...extra,
    };
  }

  function github(pages: Record<string, unknown>) {
    const calls: string[] = [];
    const fetchImpl = ((input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(url);
      return Promise.resolve(
        url in pages
          ? new Response(JSON.stringify(pages[url]), { status: 200 })
          : new Response('{"message":"Not Found"}', { status: 404 })
      );
    }) as typeof fetch;
    return { calls, fetchImpl };
  }

  function choose(fetchImpl: typeof fetch, version = 'latest') {
    return fetchToolRelease(nuclei, version, {}, {}, fetchImpl, now);
  }

  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  afterEach(() => {
    warn.mockClear();
  });

  it('uses the newest release and asks for nothing else when it has its files', async () => {
    const { calls, fetchImpl } = github({ [latestUrl]: release('v9.3.0') });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.3.0');
    expect(calls).toEqual([latestUrl]);
    expect(warn).not.toHaveBeenCalled();
  });

  it('uses the release before the newest one while that has no files, and says so', async () => {
    for (const published_at of [anHourAgo, aWeekAgo]) {
      warn.mockClear();
      const newest = release('v9.3.0', [], { published_at });
      const { calls, fetchImpl } = github({
        [latestUrl]: newest,
        [listUrl]: [newest, release('v9.2.1'), release('v9.2.0')],
      });
      const chosen = await choose(fetchImpl);
      expect(chosen.tag_name).toBe('v9.2.1');
      expect(selectReleaseAsset(nuclei, chosen.assets, 'arm64').name).toBe(
        'nuclei_9.2.1_linux_arm64.zip'
      );
      expect(calls).toEqual([latestUrl, listUrl]);
      expect(warn.mock.calls).toEqual([
        [expect.stringMatching(/^nuclei v9\.3\.0 .* using v9\.2\.1/)],
      ]);
    }
  });

  it('waits for the files of both architectures while a new release is being uploaded', async () => {
    const onlyOne = release('v9.3.0', ['linux_amd64'], { published_at: anHourAgo });
    const unfinished = release('v9.3.0', undefined, { published_at: anHourAgo });
    unfinished.assets[1]!.state = 'starter';
    for (const newest of [onlyOne, unfinished]) {
      const { fetchImpl } = github({
        [latestUrl]: newest,
        [listUrl]: [newest, release('v9.2.1')],
      });
      expect((await choose(fetchImpl)).tag_name).toBe('v9.2.1');
    }
  });

  it('chooses the highest earlier version, never a draft, prerelease or newer line', async () => {
    const newest = release('v9.10.0', [], { published_at: anHourAgo });
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [
        release('v10.0.0'),
        newest,
        release('v8.7.9'),
        release('v9.9.3', undefined, { draft: true }),
        release('v9.9.2', undefined, { prerelease: true }),
        release('v9.9.2-rc.1'),
        release('v9.9.1', []),
        release('v9.2.0'),
        release('v9.9.0'),
      ],
    });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.9.0');
  });

  it('skips an earlier release that lacks a file for one architecture, however old it is', async () => {
    const newest = release('v9.3.0', [], { published_at: anHourAgo });
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [newest, release('v9.2.1', ['linux_amd64']), release('v9.2.0')],
    });
    expect((await choose(fetchImpl)).tag_name).toBe('v9.2.0');
  });

  it('stops when GitHub does not list the earlier releases', async () => {
    const { fetchImpl } = github({ [latestUrl]: release('v9.3.0', []) });
    await expect(choose(fetchImpl)).rejects.toThrow(/^HTTP 404 for .*per_page=30/);
  });

  it('stops when no earlier release has files', async () => {
    const newest = release('v9.3.0', []);
    const { fetchImpl } = github({
      [latestUrl]: newest,
      [listUrl]: [newest, release('v9.2.1', [])],
    });
    await expect(choose(fetchImpl)).rejects.toThrow(
      /nuclei v9\.3\.0 has no usable files yet, and neither does an earlier release/
    );
  });

  it('never replaces a version that was asked for', async () => {
    const pinned = release('v9.3.0', [], { published_at: anHourAgo });
    const { calls, fetchImpl } = github({
      [`${api}/tags/v9.3.0`]: pinned,
      [listUrl]: [pinned, release('v9.2.1')],
    });
    const chosen = await choose(fetchImpl, 'v9.3.0');
    expect(calls).toEqual([`${api}/tags/v9.3.0`]);
    expect(() => selectReleaseAsset(nuclei, chosen.assets, 'amd64')).toThrow(
      /Expected exactly 1 release asset for nuclei \(amd64\), found 0/
    );
  });

  it('still stops when a release names its files differently', async () => {
    const renamed = release('v9.3.0', ['lin_x64', 'lin_arm']);
    const { calls, fetchImpl } = github({
      [latestUrl]: renamed,
      [listUrl]: [renamed, release('v9.2.1')],
    });
    const chosen = await choose(fetchImpl);
    expect(calls).toEqual([latestUrl]);
    expect(() => selectReleaseAsset(nuclei, chosen.assets, 'amd64')).toThrow(
      /Expected exactly 1 release asset for nuclei \(amd64\), found 0/
    );
  });
});

describe('the pinned template snapshot', () => {
  const snapshot = SCANNER_TEMPLATE_SNAPSHOTS[0]!;
  const tag = 'v1.2.3';
  const root = 'nuclei-templates-1.2.3';
  const archiveName = `${root}.tar.gz`;
  const license = 'MIT License\n\nSynthetic text for a test.\n';

  function tarEntry(name: string, body = '', type = '0', prefix = ''): Buffer {
    const data = Buffer.from(body);
    const header = Buffer.alloc(512);
    header.write(name, 0, 100);
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(data.length.toString(8).padStart(11, '0') + '\0', 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write(type, 156);
    header.write('ustar\x0000', 257);
    header.write(prefix, 345, 155);
    const sum = header.reduce((total, byte) => total + byte, 0);
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    return Buffer.concat([header, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
  }

  // The same header with the magic of the old GNU format and a fresh checksum.
  function gnuEntry(name: string): Buffer {
    const header = Buffer.from(tarEntry(name, '').subarray(0, 512));
    header.write('ustar  \0', 257);
    header.write('        ', 148);
    const sum = header.reduce((total, byte) => total + byte, 0);
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    return header;
  }

  function pax(records: Record<string, string>, type = 'x'): Buffer {
    const body = Object.entries(records)
      .map(([key, value]) => {
        const rest = ` ${key}=${value}\n`;
        let length = rest.length + 1;
        while (String(length).length + rest.length !== length) length += 1;
        return `${length}${rest}`;
      })
      .join('');
    return tarEntry('pax_header', body, type);
  }

  // One file under each listed directory, the two listed files, and entries that must stay out.
  function listed(): Buffer[] {
    return [
      pax({ comment: '65c4044bb04335e6f8cb56f1285d7acf62c27776' }, 'g'),
      tarEntry(`${root}/`, '', '5'),
      tarEntry(`${root}/.nuclei-ignore`, 'tags:\n  - "dos"\n'),
      tarEntry(`${root}/LICENSE.md`, license),
      tarEntry(`${root}/README.md`, 'not bundled'),
      tarEntry(`${root}/http/`, '', '5'),
      ...snapshot.directories.flatMap((directory) => [
        tarEntry(`${root}/${directory}/`, '', '5'),
        tarEntry(`${root}/${directory}/sample.yaml`, `id: ${directory}\n`),
      ]),
      tarEntry(
        'deep/sample-with-a-long-name.yaml',
        'id: prefixed\n',
        '0',
        `${root}/http/cves/2026`
      ),
      tarEntry(`${root}/network/detect.yaml`, 'id: not-bundled\n'),
      tarEntry(`${root}/http/osint/user.yaml`, 'id: not-bundled\n'),
      tarEntry(`${root}/profiles/link`, '', '2'),
    ];
  }

  function tarball(entries: Buffer[], tail = Buffer.alloc(1024)): Buffer {
    return gzipSync(Buffer.concat([...entries, tail]));
  }

  function sha256(buffer: Buffer): string {
    return createHash('sha256').update(buffer).digest('hex');
  }

  const dirs: string[] = [];
  function scratch(): string {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-snapshot-test-'));
    dirs.push(dir);
    return dir;
  }
  function tree(dir: string): string[] {
    return readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((entry) => !entry.isDirectory())
      .map((entry) => join(entry.parentPath, entry.name).slice(dir.length + 1))
      .sort();
  }
  const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  afterEach(() => {
    log.mockClear();
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it('names one reviewed pair and exactly the paths of the red-team template lane', () => {
    expect(SCANNER_TEMPLATE_SNAPSHOTS.map((entry) => [entry.name, entry.repo, entry.dir])).toEqual([
      ['nuclei-templates', 'projectdiscovery/nuclei-templates', 'nuclei-templates'],
    ]);
    expect(snapshot.license).toBe('MIT');
    expect([...snapshot.directories, ...snapshot.files]).toEqual([
      'http/cves',
      'http/exposures',
      'http/misconfiguration',
      'http/exposed-panels',
      'http/technologies',
      'http/vulnerabilities',
      'http/default-logins',
      'dast',
      'helpers',
      '.nuclei-ignore',
      'LICENSE.md',
    ]);
    // The passive engine keeps its own root: no listed path and no install directory is that one.
    expect(JSON.stringify(SCANNER_TEMPLATE_SNAPSHOTS)).not.toContain('nuclei-passive');
    expect(SCANNER_TEMPLATE_NOTICE_PROVENANCE.map((entry) => entry.name)).toEqual([snapshot.name]);
  });

  it('takes only a pinned tag with the digest of its archive, never latest', () => {
    const digest = 'a'.repeat(64);
    const env = { NUCLEI_TEMPLATES_VERSION: ' v10.5.7 ', NUCLEI_TEMPLATES_SHA256: digest };
    expect(resolveSnapshotPin(snapshot, env)).toEqual({
      tag: 'v10.5.7',
      version: '10.5.7',
      sha256: digest,
    });
    for (const version of [undefined, '', 'latest', '10.5.7', 'v10.5', 'v10.5.7-rc.1', 'main']) {
      expect(() =>
        resolveSnapshotPin(snapshot, { ...env, NUCLEI_TEMPLATES_VERSION: version })
      ).toThrow(/never follows latest/);
    }
    for (const sha of [undefined, '', 'sha256:' + digest, digest.slice(1), 'g'.repeat(64)]) {
      expect(() => resolveSnapshotPin(snapshot, { ...env, NUCLEI_TEMPLATES_SHA256: sha })).toThrow(
        /Set NUCLEI_TEMPLATES_SHA256/
      );
    }
  });

  it('opens codeload.github.com to the pinned source archive and to nothing else', () => {
    const repo = snapshot.repo;
    expect(buildSourceArchiveUrl(repo, tag)).toBe(
      'https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v1.2.3.tar.gz'
    );
    const codeload =
      'https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v1.2.3';
    expect(assertSafeSourceArchiveUrl(buildSourceArchiveUrl(repo, tag), repo, tag)).toContain(
      'https://github.com/'
    );
    expect(assertSafeSourceArchiveUrl(codeload, repo, tag)).toBe(codeload);
    for (const refused of [
      codeload.replace('https:', 'http:'),
      codeload.replace('v1.2.3', 'v1.2.4'),
      codeload.replace('nuclei-templates', 'other'),
      codeload.replace('tar.gz/refs/tags', 'zip/refs/heads'),
      codeload + '?token=1',
      codeload + '/../../../../other/repo/tar.gz/refs/tags/v1.2.3',
      codeload.replace('codeload.github.com', 'codeload.github.com:8443'),
      codeload.replace('codeload.github.com', 'user@codeload.github.com'),
      codeload.replace('codeload.github.com', 'codeload.github.com.example.com'),
      'https://objects.githubusercontent.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v1.2.3',
      'https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz',
    ]) {
      expect(() => assertSafeSourceArchiveUrl(refused, repo, tag), refused).toThrow(
        /^Refusing source archive URL/
      );
    }
    // A binary download still cannot be sent there.
    expect(() => assertSafeReleaseUrl(codeload)).toThrow(/Refusing/);
  });

  it('unpacks only the listed paths, as plain files, and reports what it wrote', () => {
    const out = scratch();
    const dest = join(out, 'nuclei-templates');
    const result = extractTemplateSnapshot(tarball(listed()), snapshot, '1.2.3', dest);
    expect(tree(dest)).toEqual(
      [
        '.nuclei-ignore',
        'LICENSE.md',
        'http/cves/2026/deep/sample-with-a-long-name.yaml',
        ...snapshot.directories.map((directory) => `${directory}/sample.yaml`),
      ].sort()
    );
    expect(result.files).toBe(snapshot.directories.length + 3);
    expect(result.licenseSha256).toBe(sha256(Buffer.from(license)));
    expect(readFileSync(join(dest, 'LICENSE.md'), 'utf8')).toBe(license);
    expect(readFileSync(join(dest, 'dast/sample.yaml'), 'utf8')).toBe('id: dast\n');
    expect(result.bytes).toBe(
      tree(dest).reduce((total, file) => total + readFileSync(join(dest, file)).length, 0)
    );
    // A second install replaces the first and leaves no working directory beside it.
    extractTemplateSnapshot(tarball(listed()), snapshot, '1.2.3', dest);
    expect(readdirSync(out)).toEqual(['nuclei-templates']);
  });

  it.each([
    ['an absolute path', [tarEntry('/etc/cron.d/job', 'x')], /Refusing unsafe path/],
    ['a parent segment', [tarEntry(`${root}/dast/../../escape.yaml`, 'x')], /Refusing unsafe path/],
    [
      'a parent segment in the prefix',
      [tarEntry('escape.yaml', 'x', '0', `${root}/dast/..`)],
      /Refusing unsafe path/,
    ],
    [
      'a parent segment in a pax path',
      [pax({ path: `${root}/dast/../../escape.yaml` }), tarEntry(`${root}/dast/ok.yaml`, 'x')],
      /Refusing unsafe path/,
    ],
    ['a backslash', [tarEntry(`${root}/dast/a\\b.yaml`, 'x')], /Refusing unsafe path/],
    ['an entry outside the root', [tarEntry('other/dast/a.yaml', 'x')], /outside nuclei-templates/],
    [
      'a symbolic link in a listed directory',
      [tarEntry(`${root}/dast/link.yaml`, '', '2')],
      /not a regular file/,
    ],
    [
      'a hard link in a listed directory',
      [tarEntry(`${root}/helpers/link`, '', '1')],
      /not a regular file/,
    ],
    ['a link in place of a listed file', [tarEntry(`${root}/LICENSE.md`, '', '2')], /LICENSE/],
    [
      'the same file twice',
      [tarEntry(`${root}/dast/sample.yaml`, 'again')],
      /Refusing duplicate entry/,
    ],
    ['a GNU long name entry', [tarEntry('././@LongLink', 'x', 'L')], /Unsupported tar entry type/],
    ['an old GNU header', [gnuEntry(`${root}/dast/gnu.yaml`)], /not POSIX ustar/],
    ['a pax size override', [pax({ size: '1' }), tarEntry(`${root}/x`, 'x')], /Unsupported pax/],
  ])('refuses %s and writes nothing', (_name, extra, message) => {
    const out = scratch();
    const dest = join(out, 'nuclei-templates');
    expect(() =>
      extractTemplateSnapshot(tarball([...listed(), ...extra]), snapshot, '1.2.3', dest)
    ).toThrow(message);
    expect(readdirSync(out)).toEqual([]);
  });

  it('refuses a damaged, unfinished, incomplete or oversize archive', () => {
    const out = scratch();
    const dest = join(out, 'nuclei-templates');
    const extract = (archive: Buffer, spec: TemplateSnapshotSpec = snapshot) =>
      extractTemplateSnapshot(archive, spec, '1.2.3', dest);
    // The global pax header and its record take the first two blocks; the third is a header.
    const damaged = Buffer.concat(listed());
    damaged[1024 + 5] = damaged[1024 + 5]! ^ 0xff;
    expect(() => extract(gzipSync(Buffer.concat([damaged, Buffer.alloc(1024)])))).toThrow(
      /checksum mismatch/
    );
    expect(() => extract(tarball(listed(), Buffer.alloc(0)))).toThrow(/no end marker/);
    expect(() =>
      extract(tarball(listed(), Buffer.concat([Buffer.alloc(1024), Buffer.from('x')])))
    ).toThrow(/data after its end marker/);
    expect(() => extract(Buffer.from('not gzip'))).toThrow(/Could not unpack/);
    const withoutDast = listed().filter((entry) => !entry.subarray(0, 100).includes('/dast/'));
    expect(() => extract(tarball(withoutDast))).toThrow(/has no files for dast\./);
    const limits = snapshot.limits;
    for (const tight of [
      { ...limits, files: 3 },
      { ...limits, bytes: 40 },
      { ...limits, fileBytes: 8 },
    ]) {
      expect(() => extract(tarball(listed()), { ...snapshot, limits: tight })).toThrow(
        /over its limit/
      );
    }
    expect(() =>
      extract(tarball(listed()), { ...snapshot, limits: { ...limits, tarBytes: 512 } })
    ).toThrow(/Could not unpack/);
    expect(readdirSync(out)).toEqual([]);
    expect(safeArchivePath(`${root}/dast/`)).toEqual([root, 'dast']);
    expect(listTarEntries(Buffer.concat([...listed(), Buffer.alloc(1024)])).at(-1)).toMatchObject({
      path: `${root}/profiles/link`,
      type: 'other',
    });
  });

  function github(archive: Buffer, options: { published?: string; redirect?: string } = {}) {
    const calls: string[] = [];
    const sums = `${options.published ?? sha256(archive)}  ${archiveName}\n${'b'.repeat(64)}  ${root}.zip\n`;
    const release = {
      tag_name: tag,
      draft: false,
      prerelease: false,
      assets: [
        {
          name: `${root}_checksums.txt`,
          state: 'uploaded',
          digest: `sha256:${sha256(Buffer.from(sums))}`,
          browser_download_url: `https://github.com/${snapshot.repo}/releases/download/${tag}/${root}_checksums.txt`,
        },
      ],
    };
    const pages: Record<string, () => Response> = {
      [`https://api.github.com/repos/${snapshot.repo}/releases/tags/${tag}`]: () =>
        new Response(JSON.stringify(release)),
      [release.assets[0]!.browser_download_url]: () => new Response(sums),
      [`https://github.com/${snapshot.repo}/archive/refs/tags/${tag}.tar.gz`]: () =>
        new Response('', {
          status: 302,
          headers: {
            location:
              options.redirect ??
              `https://codeload.github.com/${snapshot.repo}/tar.gz/refs/tags/${tag}`,
          },
        }),
      [`https://codeload.github.com/${snapshot.repo}/tar.gz/refs/tags/${tag}`]: () =>
        new Response(new Uint8Array(archive)),
    };
    const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      calls.push(url);
      expect(init?.redirect).toBe('manual');
      return Promise.resolve(pages[url]?.() ?? new Response('Not Found', { status: 404 }));
    }) as typeof fetch;
    return { calls, fetchImpl };
  }

  function install(
    archive: Buffer,
    pinned: string,
    options: { published?: string; redirect?: string } = {}
  ) {
    const out = scratch();
    const { calls, fetchImpl } = github(archive, options);
    const result = installTemplateSnapshot(snapshot, {
      outDir: out,
      env: { NUCLEI_TEMPLATES_VERSION: tag, NUCLEI_TEMPLATES_SHA256: pinned },
      apiHeaders: {},
      downloadHeaders: {},
      fetchImpl,
    });
    return { out, calls, result };
  }

  it('installs an archive that matches the pinned digest and the release checksums file', async () => {
    const archive = tarball(listed());
    const { out, calls, result } = install(archive, sha256(archive));
    await expect(result).resolves.toEqual([
      'nuclei-templates',
      {
        repo: 'projectdiscovery/nuclei-templates',
        tag,
        asset: archiveName,
        url: `https://github.com/${snapshot.repo}/archive/refs/tags/${tag}.tar.gz`,
        sha256: sha256(archive),
        license: 'MIT',
        license_sha256: sha256(Buffer.from(license)),
        files: snapshot.directories.length + 3,
        bytes: expect.any(Number) as number,
        paths: [...snapshot.directories, ...snapshot.files],
      },
    ]);
    expect(calls).toEqual([
      `https://api.github.com/repos/${snapshot.repo}/releases/tags/${tag}`,
      `https://github.com/${snapshot.repo}/releases/download/${tag}/${root}_checksums.txt`,
      `https://github.com/${snapshot.repo}/archive/refs/tags/${tag}.tar.gz`,
      `https://codeload.github.com/${snapshot.repo}/tar.gz/refs/tags/${tag}`,
    ]);
    expect(existsSync(join(out, 'nuclei-templates/http/cves/sample.yaml'))).toBe(true);
  });

  it('refuses a pin that the release does not publish, before it downloads the archive', async () => {
    const archive = tarball(listed());
    const { out, calls, result } = install(archive, 'c'.repeat(64));
    await expect(result).rejects.toThrow(
      /NUCLEI_TEMPLATES_SHA256 is c{64}, but the nuclei-templates v1\.2\.3 release publishes/
    );
    expect(calls.some((url) => url.includes('/archive/') || url.includes('codeload'))).toBe(false);
    expect(readdirSync(out)).toEqual([]);
  });

  it('refuses archive bytes that differ from a pin the release does publish', async () => {
    const archive = tarball(listed());
    const served = tarball([...listed(), tarEntry(`${root}/dast/added.yaml`, 'id: added\n')]);
    const { out, result } = install(served, sha256(archive), { published: sha256(archive) });
    await expect(result).rejects.toThrow(/SHA-256 mismatch for nuclei-templates/);
    expect(readdirSync(out)).toEqual([]);
  });

  it('refuses a redirect that leaves the pinned repository and tag', async () => {
    const archive = tarball(listed());
    for (const redirect of [
      'https://codeload.github.com/other/repo/tar.gz/refs/tags/v1.2.3',
      `https://codeload.github.com/${snapshot.repo}/tar.gz/refs/heads/main`,
      'https://evil.example/archive.tar.gz',
    ]) {
      const { out, result } = install(archive, sha256(archive), { redirect });
      await expect(result).rejects.toThrow(/^Refusing source archive URL/);
      expect(readdirSync(out)).toEqual([]);
    }
  });

  it('records the snapshot beside the binaries and refuses an unknown item name', async () => {
    const archive = tarball(listed());
    const out = scratch();
    const { fetchImpl } = github(archive);
    const env = { NUCLEI_TEMPLATES_VERSION: tag, NUCLEI_TEMPLATES_SHA256: sha256(archive) };
    const manifest = await installAllScannerTools({
      arch: 'arm64',
      outDir: out,
      env,
      fetchImpl,
      only: ['nuclei-templates'],
    });
    expect(manifest.tools).toEqual({});
    expect(manifest.templates['nuclei-templates']).toMatchObject({ tag, sha256: sha256(archive) });
    expect(JSON.parse(readFileSync(join(out, 'versions.json'), 'utf8'))).toEqual(manifest);
    for (const only of [[], ['nuclei-templates', 'nmap']]) {
      await expect(
        installAllScannerTools({ arch: 'arm64', outDir: out, env, fetchImpl, only })
      ).rejects.toThrow(/--only takes names from this list: opengrep, .*katana, nuclei-templates$/);
    }
    // Without a pin nothing is installed: the script has no default tag or digest of its own.
    // A full install stops there too, before it asks GitHub for any binary.
    const none = vi.fn<typeof fetch>();
    await expect(
      installAllScannerTools({ arch: 'arm64', outDir: join(out, 'full'), env: {}, fetchImpl: none })
    ).rejects.toThrow(/Set NUCLEI_TEMPLATES_VERSION/);
    expect(none).not.toHaveBeenCalled();
    expect(existsSync(join(out, 'full'))).toBe(false);
    await expect(
      installAllScannerTools({
        arch: 'arm64',
        outDir: out,
        env: {},
        fetchImpl,
        only: ['nuclei-templates'],
      })
    ).rejects.toThrow(/Set NUCLEI_TEMPLATES_VERSION/);
  });
});
