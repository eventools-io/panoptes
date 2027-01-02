// Downloads and verifies the 10 optional Panoptes scanner binaries from upstream GitHub
// Releases for a target Linux architecture (`amd64` or `arm64`), and one pinned snapshot of the
// nuclei-templates repository.
//
// Each tool defaults to the latest upstream release (`<TOOL>_VERSION=latest`) and can be
// overridden by environment variable or build ARG. While the latest release is still without its
// files, the newest earlier release is used. Every download is verified against the release
// asset's live SHA-256 digest from the GitHub Releases API (or a release checksum file when an
// older release lacks an API digest) before extraction.
//
// The template snapshot never follows `latest`. Its release tag and the SHA-256 of that tag's
// source archive are both set by the caller (`NUCLEI_TEMPLATES_VERSION`,
// `NUCLEI_TEMPLATES_SHA256`; the Dockerfile pins them). The archive must match that digest and
// the checksums file of the release, and only the listed paths are unpacked.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { gunzipSync } from 'node:zlib';

function isMainModule() {
  if (typeof import.meta.main === 'boolean') return import.meta.main;
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === import.meta.filename;
  } catch {
    return false;
  }
}

export const SCANNER_TOOLS = [
  {
    name: 'opengrep',
    bin: 'opengrep',
    repo: 'opengrep/opengrep',
    envVar: 'OPENGREP_VERSION',
    license: 'LGPL-2.1',
    format: 'raw',
    patterns: {
      amd64: /^opengrep_linux_x86$/,
      arm64: /^opengrep_linux_aarch64$/,
    },
  },
  {
    name: 'gitleaks',
    bin: 'gitleaks',
    repo: 'gitleaks/gitleaks',
    envVar: 'GITLEAKS_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^gitleaks_[^/]+_linux_x64\.tar\.gz$/,
      arm64: /^gitleaks_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'kingfisher',
    bin: 'kingfisher',
    repo: 'mongodb/kingfisher',
    envVar: 'KINGFISHER_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^kingfisher-linux-x64\.tgz$/,
      arm64: /^kingfisher-linux-arm64\.tgz$/,
    },
  },
  {
    name: 'trivy',
    bin: 'trivy',
    repo: 'aquasecurity/trivy',
    envVar: 'TRIVY_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^trivy_[^/]+_Linux-64bit\.tar\.gz$/,
      arm64: /^trivy_[^/]+_Linux-ARM64\.tar\.gz$/,
    },
  },
  {
    name: 'syft',
    bin: 'syft',
    repo: 'anchore/syft',
    envVar: 'SYFT_VERSION',
    license: 'Apache-2.0',
    format: 'tar.gz',
    patterns: {
      amd64: /^syft_[^/]+_linux_amd64\.tar\.gz$/,
      arm64: /^syft_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'osv-scanner',
    bin: 'osv-scanner',
    repo: 'google/osv-scanner',
    envVar: 'OSV_SCANNER_VERSION',
    license: 'Apache-2.0',
    format: 'raw',
    patterns: {
      amd64: /^osv-scanner_linux_amd64$/,
      arm64: /^osv-scanner_linux_arm64$/,
    },
  },
  {
    name: 'zizmor',
    bin: 'zizmor',
    repo: 'zizmorcore/zizmor',
    envVar: 'ZIZMOR_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^zizmor-x86_64-unknown-linux-gnu\.tar\.gz$/,
      arm64: /^zizmor-aarch64-unknown-linux-gnu\.tar\.gz$/,
    },
  },
  {
    name: 'actionlint',
    bin: 'actionlint',
    repo: 'rhysd/actionlint',
    envVar: 'ACTIONLINT_VERSION',
    license: 'MIT',
    format: 'tar.gz',
    patterns: {
      amd64: /^actionlint_[^/]+_linux_amd64\.tar\.gz$/,
      arm64: /^actionlint_[^/]+_linux_arm64\.tar\.gz$/,
    },
  },
  {
    name: 'nuclei',
    bin: 'nuclei',
    repo: 'projectdiscovery/nuclei',
    envVar: 'NUCLEI_VERSION',
    license: 'MIT',
    format: 'zip',
    patterns: {
      amd64: /^nuclei_[^/]+_linux_amd64\.zip$/,
      arm64: /^nuclei_[^/]+_linux_arm64\.zip$/,
    },
  },
  // Used only by the authorized red-team crawl lane, never by a default scan.
  {
    name: 'katana',
    bin: 'katana',
    repo: 'projectdiscovery/katana',
    envVar: 'KATANA_VERSION',
    license: 'MIT',
    format: 'zip',
    patterns: {
      amd64: /^katana_[^/]+_linux_amd64\.zip$/,
      arm64: /^katana_[^/]+_linux_arm64\.zip$/,
    },
  },
];

const MEBIBYTE = 1024 * 1024;

// Template data for the authorized red-team template lane. It is never a trusted root of the
// passive nuclei engine. Only `directories` and `files` leave the source archive, unmodified,
// because official templates are signed.
export const SCANNER_TEMPLATE_SNAPSHOTS = [
  {
    name: 'nuclei-templates',
    repo: 'projectdiscovery/nuclei-templates',
    versionEnvVar: 'NUCLEI_TEMPLATES_VERSION',
    sha256EnvVar: 'NUCLEI_TEMPLATES_SHA256',
    license: 'MIT',
    licenseFile: 'LICENSE.md',
    dir: 'nuclei-templates',
    directories: [
      'http/cves',
      'http/exposures',
      'http/misconfiguration',
      'http/exposed-panels',
      'http/technologies',
      'http/vulnerabilities',
      'http/default-logins',
      'dast',
      'helpers',
    ],
    files: ['.nuclei-ignore', 'LICENSE.md'],
    limits: {
      archiveBytes: 64 * MEBIBYTE,
      tarBytes: 256 * MEBIBYTE,
      files: 25_000,
      bytes: 128 * MEBIBYTE,
      fileBytes: 32 * MEBIBYTE,
    },
  },
];

const ALLOWED_DOWNLOAD_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

const ALLOWED_API_HOSTS = new Set(['api.github.com', ...ALLOWED_DOWNLOAD_HOSTS]);
const MAX_REDIRECTS = 5;
const UPLOAD_GRACE_MS = 24 * 60 * 60 * 1000;

function assertSafeApiOrReleaseUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_API_HOSTS.has(parsed.hostname)) {
    throw new Error(`Refusing URL outside GitHub API/release hosts: ${rawUrl}`);
  }
  return parsed.toString();
}

export function normalizeArch(raw) {
  const value = String(raw || '').toLowerCase();
  if (value === 'amd64' || value === 'x64' || value === 'x86_64') return 'amd64';
  if (value === 'arm64' || value === 'aarch64') return 'arm64';
  throw new Error(`Unsupported target architecture: ${raw}`);
}

export function resolveToolVersion(tool, env = process.env) {
  const raw = (env[tool.envVar] ?? 'latest').trim();
  if (raw === '' || raw.toLowerCase() === 'latest') return 'latest';
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(raw)) {
    throw new Error(`Invalid version override for ${tool.name}: ${raw}`);
  }
  return raw;
}

export function buildReleaseApiUrl(repo, version) {
  if (version === 'latest') {
    return `https://api.github.com/repos/${repo}/releases/latest`;
  }
  return `https://api.github.com/repos/${repo}/releases/tags/${encodeURIComponent(version)}`;
}

export function assertSafeReleaseUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:' || !ALLOWED_DOWNLOAD_HOSTS.has(parsed.hostname)) {
    throw new Error(`Refusing download URL outside GitHub release hosts: ${rawUrl}`);
  }
  return parsed.toString();
}

export function selectReleaseAsset(tool, assets, arch) {
  const pattern = tool.patterns[arch];
  if (!pattern) throw new Error(`No asset pattern for ${tool.name} on ${arch}`);
  const matches = (assets ?? []).filter(
    (asset) => typeof asset?.name === 'string' && pattern.test(asset.name)
  );
  if (matches.length !== 1) {
    const names = (assets ?? []).map((a) => a?.name).filter(Boolean);
    throw new Error(
      `Expected exactly 1 release asset for ${tool.name} (${arch}), found ${matches.length}. Available: ${names.slice(0, 12).join(', ')}`
    );
  }
  const chosen = matches[0];
  assertSafeReleaseUrl(chosen.browser_download_url);
  return chosen;
}

export function parseApiDigest(digest) {
  if (typeof digest !== 'string') return null;
  const match = /^sha256:([0-9a-f]{64})$/i.exec(digest.trim());
  return match ? match[1].toLowerCase() : null;
}

export function parseChecksumFile(text, assetName) {
  for (const line of String(text).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/i.exec(trimmed);
    if (!match) continue;
    const candidate = match[2].trim().replace(/^\.\//, '');
    if (candidate === assetName || candidate.endsWith('/' + assetName)) {
      return match[1].toLowerCase();
    }
  }
  return null;
}

export function verifyBufferSha256(buffer, expectedHex, label) {
  const actual = createHash('sha256').update(buffer).digest('hex');
  if (actual !== expectedHex.toLowerCase()) {
    throw new Error(
      `SHA-256 mismatch for ${label}: expected ${expectedHex.toLowerCase()}, got ${actual}`
    );
  }
  return actual;
}

function readGithubToken(env = process.env) {
  const secretPath = env.GITHUB_TOKEN_FILE || '/run/secrets/github_token';
  try {
    if (existsSync(secretPath)) {
      const token = readFileSync(secretPath, 'utf8').trim();
      if (token) return token;
    }
  } catch {
    // Secret file is optional in local builds.
  }
  const fromEnv = (env.GITHUB_TOKEN || '').trim();
  return fromEnv || null;
}

// `validate` replaces the default host allowlist for one request and each of its redirects. Only
// the source archive download passes one, so no binary download can reach another host.
export async function fetchWithRetry(
  url,
  init = {},
  attempts = 3,
  fetchImpl = fetch,
  validate = null
) {
  let lastError;
  let currentInit = init;
  const isApiRequest = new URL(url).hostname === 'api.github.com';
  const validateUrl = validate ?? (isApiRequest ? assertSafeApiOrReleaseUrl : assertSafeReleaseUrl);
  validateUrl(url);

  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      let currentUrl = url;
      let requestInit = currentInit;
      let response;
      for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
        response = await fetchImpl(currentUrl, {
          ...requestInit,
          redirect: 'manual',
          signal: globalThis.AbortSignal.timeout(120_000),
        });
        if (response.status >= 300 && response.status < 400) {
          const location = response.headers?.get?.('location');
          if (!location) {
            throw new Error(
              `Redirect (${response.status}) missing Location header for ${currentUrl}`
            );
          }
          if (hop === MAX_REDIRECTS) {
            throw new Error(`Too many redirects while fetching ${url}`);
          }
          const nextUrl = validateUrl(new URL(location, currentUrl).toString());
          const prevHost = new URL(currentUrl).hostname;
          const nextHost = new URL(nextUrl).hostname;
          if (
            prevHost !== nextHost &&
            requestInit.headers &&
            typeof requestInit.headers === 'object'
          ) {
            const strippedHeaders = Object.fromEntries(
              Object.entries(requestInit.headers).filter(
                ([key]) => key.toLowerCase() !== 'authorization'
              )
            );
            requestInit = { ...requestInit, headers: strippedHeaders };
          }
          currentUrl = nextUrl;
          continue;
        }
        break;
      }
      if (response.ok) return response;
      const detail = await response.text().catch(() => '');
      // Some public upstream GitHub orgs (e.g. aquasecurity) enforce an org IP allowlist
      // on authenticated requests carrying another repo's GITHUB_TOKEN while permitting
      // anonymous reads of public releases. Drop Authorization once and retry immediately.
      const headers =
        currentInit.headers && typeof currentInit.headers === 'object' ? currentInit.headers : null;
      const hasAuth =
        headers !== null &&
        Object.keys(headers).some(
          (key) => key.toLowerCase() === 'authorization' && Boolean(headers[key])
        );
      if (response.status === 403 && hasAuth && /ip allow list|saml/i.test(detail)) {
        const strippedHeaders = Object.fromEntries(
          Object.entries(headers).filter(([key]) => key.toLowerCase() !== 'authorization')
        );
        currentInit = { ...currentInit, headers: strippedHeaders };
        continue;
      }
      const retryable = response.status === 429 || response.status >= 500;
      lastError = new Error(`HTTP ${response.status} for ${url}: ${detail.slice(0, 200)}`);
      if (!retryable || attempt === attempts) {
        if (!retryable) lastError.nonRetryable = true;
        throw lastError;
      }
    } catch (error) {
      lastError = error;
      // Never retry explicit URL/redirect policy refusals or non-retryable HTTP 4xx errors.
      if (
        attempt === attempts ||
        (error instanceof Error &&
          (/^Refusing /.test(error.message) || error.nonRetryable === true))
      ) {
        throw error;
      }
    }
    await new Promise((r) => globalThis.setTimeout(r, 1000 * attempt));
  }
  throw lastError;
}

function findBinaryRecursive(dir, targetName, depth = 0) {
  if (depth > 4) return null;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isFile() && entry.name === targetName) return full;
    if (entry.isDirectory()) {
      const nested = findBinaryRecursive(full, targetName, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

const CHECKSUM_ASSET_RE = /(?:checksums?\.txt|sha256sums(?:\.txt)?)$/i;

// Reads the entry for `fileName` from a release checksums file. The file itself is checked against
// its API digest when the release has one.
async function readReleaseChecksum(checksumAsset, fileName, downloadHeaders, fetchImpl = fetch) {
  const checksumUrl = assertSafeReleaseUrl(checksumAsset.browser_download_url);
  const checksumResp = await fetchWithRetry(
    checksumUrl,
    { headers: downloadHeaders },
    3,
    fetchImpl
  );
  const checksumBuf = Buffer.from(await checksumResp.arrayBuffer());
  const checksumAssetDigest = parseApiDigest(checksumAsset.digest);
  if (checksumAssetDigest) {
    verifyBufferSha256(checksumBuf, checksumAssetDigest, checksumAsset.name);
  }
  const parsed = parseChecksumFile(checksumBuf.toString('utf8'), fileName);
  if (!parsed) {
    throw new Error(`Checksum entry for ${fileName} not found in ${checksumAsset.name}.`);
  }
  return parsed;
}

async function resolveExpectedSha256(asset, releaseAssets, downloadHeaders, fetchImpl = fetch) {
  const direct = parseApiDigest(asset.digest);
  if (direct) return direct;

  const checksumAsset = (releaseAssets ?? []).find(
    (entry) => typeof entry?.name === 'string' && CHECKSUM_ASSET_RE.test(entry.name)
  );
  if (!checksumAsset) {
    throw new Error(`Release asset ${asset.name} has no API digest and no checksums file.`);
  }
  return readReleaseChecksum(checksumAsset, asset.name, downloadHeaders, fetchImpl);
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function fetchWebReleaseMetadata(repo, requestedVersion, downloadHeaders, fetchImpl = fetch) {
  let tag = requestedVersion;
  if (tag === 'latest') {
    const latestUrl = assertSafeReleaseUrl(`https://github.com/${repo}/releases/latest`);
    const resp = await fetchImpl(latestUrl, {
      headers: downloadHeaders,
      redirect: 'manual',
      signal: globalThis.AbortSignal.timeout(120_000),
    });
    const location = resp.headers?.get?.('location');
    if (resp.status < 300 || resp.status >= 400 || !location) {
      throw new Error(`Unable to resolve latest release redirect for ${repo}: HTTP ${resp.status}`);
    }
    const targetUrl = assertSafeReleaseUrl(new URL(location, latestUrl).toString());
    const parsedTarget = new URL(targetUrl);
    const tagMatch = new RegExp(`^/${escapeRegExp(repo)}/releases/tag/([^/?#]+)$`, 'i').exec(
      parsedTarget.pathname
    );
    if (!tagMatch?.[1]) {
      throw new Error(`Unexpected release redirect path for ${repo}: ${targetUrl}`);
    }
    tag = decodeURIComponent(tagMatch[1]);
  }

  const expandedUrl = assertSafeReleaseUrl(
    `https://github.com/${repo}/releases/expanded_assets/${encodeURIComponent(tag)}`
  );
  const expandedResp = await fetchWithRetry(
    expandedUrl,
    { headers: downloadHeaders },
    3,
    fetchImpl
  );
  const html = await expandedResp.text();
  const escapedRepo = escapeRegExp(repo);
  const escapedTag = escapeRegExp(tag);
  const escapedEncodedTag = escapeRegExp(encodeURIComponent(tag));
  const tagPattern =
    escapedTag === escapedEncodedTag ? escapedTag : `(?:${escapedTag}|${escapedEncodedTag})`;
  const hrefRe = new RegExp(
    `href=["']/${escapedRepo}/releases/download/${tagPattern}/([^"'/?#]+)["']`,
    'gi'
  );
  const seen = new Set();
  const assets = [];
  for (const match of html.matchAll(hrefRe)) {
    const rawName = match[1];
    if (!rawName) continue;
    const name = decodeURIComponent(rawName);
    if (seen.has(name) || name.includes('/')) continue;
    seen.add(name);
    assets.push({
      name,
      browser_download_url: assertSafeReleaseUrl(
        `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(name)}`
      ),
    });
  }
  if (assets.length === 0) {
    throw new Error(`No release assets parsed from ${expandedUrl}`);
  }
  return { tag_name: tag, assets };
}

export async function fetchReleaseMetadata(
  repo,
  requestedVersion,
  apiHeaders,
  downloadHeaders,
  fetchImpl = fetch
) {
  const apiUrl = buildReleaseApiUrl(repo, requestedVersion);
  try {
    const releaseResp = await fetchWithRetry(apiUrl, { headers: apiHeaders }, 3, fetchImpl);
    return await releaseResp.json();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!/^HTTP (?:403|429) for https:\/\/api\.github\.com\//.test(message)) {
      throw error;
    }
    return await fetchWebReleaseMetadata(repo, requestedVersion, downloadHeaders, fetchImpl);
  }
}

function uploadedAssets(release) {
  return (release.assets ?? []).filter(
    (asset) => asset?.state === undefined || asset.state === 'uploaded'
  );
}

function hasEveryArchitecture(tool, release) {
  const uploaded = uploadedAssets(release);
  return Object.values(tool.patterns).every((pattern) =>
    uploaded.some((asset) => pattern.test(asset.name))
  );
}

// Some projects publish a release before they upload its files. Such a release is not usable yet:
// it has no files at all, or it is new and lacks a file for one of the architectures. An older
// release that has files, but not under the expected names, is a change that needs a maintainer.
function isStillPublishing(tool, release, now) {
  if (uploadedAssets(release).length === 0) return true;
  const isNew = now - Date.parse(release.published_at) < UPLOAD_GRACE_MS;
  return isNew && !hasEveryArchitecture(tool, release);
}

function parseStableVersion(tag) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(tag));
  return match ? match.slice(1).map(Number) : null;
}

function compareVersions(a, b) {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

function newestEarlierRelease(tool, releases, latestTag) {
  const latest = parseStableVersion(latestTag);
  if (!latest || !Array.isArray(releases)) return null;
  const earlier = releases
    .filter((release) => !release.draft && !release.prerelease)
    .filter((release) => hasEveryArchitecture(tool, release))
    .map((release) => ({ release, version: parseStableVersion(release.tag_name) }))
    .filter(({ version }) => version && compareVersions(version, latest) < 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  return earlier[0]?.release ?? null;
}

// Only `latest` may resolve to an earlier release. A requested version is installed or fails, so
// the images are published with exactly the versions that the compatibility check tested.
export async function fetchToolRelease(
  tool,
  requestedVersion,
  apiHeaders,
  downloadHeaders,
  fetchImpl = fetch,
  now = Date.now()
) {
  const release = await fetchReleaseMetadata(
    tool.repo,
    requestedVersion,
    apiHeaders,
    downloadHeaders,
    fetchImpl
  );
  if (requestedVersion !== 'latest' || !isStillPublishing(tool, release, now)) return release;

  const listUrl = `https://api.github.com/repos/${tool.repo}/releases?per_page=30`;
  const listResp = await fetchWithRetry(listUrl, { headers: apiHeaders }, 3, fetchImpl);
  const earlier = newestEarlierRelease(tool, await listResp.json(), release.tag_name);
  if (!earlier) {
    throw new Error(
      `${tool.name} ${release.tag_name} has no usable files yet, and neither does an earlier release.`
    );
  }
  console.warn(
    `${tool.name} ${release.tag_name} has no usable files yet, using ${earlier.tag_name} instead.`
  );
  return earlier;
}

export function resolveSnapshotPin(snapshot, env = process.env) {
  const tag = String(env[snapshot.versionEnvVar] ?? '').trim();
  const sha256 = String(env[snapshot.sha256EnvVar] ?? '')
    .trim()
    .toLowerCase();
  if (!/^v\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(tag)) {
    throw new Error(
      `Set ${snapshot.versionEnvVar} to one reviewed ${snapshot.name} release tag such as v10.5.7. The snapshot never follows latest.`
    );
  }
  if (!/^[0-9a-f]{64}$/.test(sha256)) {
    throw new Error(
      `Set ${snapshot.sha256EnvVar} to the SHA-256 of the ${snapshot.name} ${tag} source archive.`
    );
  }
  return { tag, version: tag.slice(1), sha256 };
}

export function buildSourceArchiveUrl(repo, tag) {
  return `https://github.com/${repo}/archive/refs/tags/${tag}.tar.gz`;
}

// GitHub serves a source archive from codeload.github.com. Only the two exact addresses of the
// pinned repository and tag pass, so that host is open to nothing else.
export function assertSafeSourceArchiveUrl(rawUrl, repo, tag) {
  const parsed = new URL(rawUrl);
  const expectedPath =
    parsed.hostname === 'github.com'
      ? `/${repo}/archive/refs/tags/${tag}.tar.gz`
      : parsed.hostname === 'codeload.github.com'
        ? `/${repo}/tar.gz/refs/tags/${tag}`
        : null;
  if (
    parsed.protocol !== 'https:' ||
    expectedPath === null ||
    parsed.pathname !== expectedPath ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new Error(`Refusing source archive URL outside the pinned repository and tag: ${rawUrl}`);
  }
  return parsed.toString();
}

async function readBodyCapped(response, maxBytes, label) {
  const tooLarge = () => new Error(`${label} is larger than its limit of ${maxBytes} bytes.`);
  const declared = Number(response.headers?.get?.('content-length') ?? Number.NaN);
  if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge();
  const reader = response.body?.getReader?.();
  if (!reader) {
    const whole = Buffer.from(await response.arrayBuffer());
    if (whole.length > maxBytes) throw tooLarge();
    return whole;
  }
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw tooLarge();
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

const TAR_BLOCK = 512;

function printable(name) {
  return JSON.stringify(String(name).slice(0, 200));
}

function tarText(field) {
  const end = field.indexOf(0);
  return field.subarray(0, end === -1 ? field.length : end).toString('utf8');
}

function tarNumber(field, label) {
  const text = tarText(field).trim();
  if ((field[0] & 0x80) !== 0 || !/^[0-7]*$/.test(text)) {
    throw new Error(`Unsupported tar ${label} field.`);
  }
  return text === '' ? 0 : Number.parseInt(text, 8);
}

function isZeroFilled(bytes) {
  for (const byte of bytes) if (byte !== 0) return false;
  return true;
}

function parsePaxRecords(data) {
  const records = new Map();
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    const lengthText = space === -1 ? '' : data.subarray(offset, space).toString('latin1');
    const end = offset + Number(lengthText);
    if (!/^[1-9][0-9]{0,9}$/.test(lengthText) || end > data.length || data[end - 1] !== 0x0a) {
      throw new Error('Malformed pax header in tar archive.');
    }
    const record = data.subarray(space + 1, end - 1).toString('utf8');
    const equals = record.indexOf('=');
    if (equals <= 0) throw new Error('Malformed pax header in tar archive.');
    records.set(record.slice(0, equals), record.slice(equals + 1));
    offset = end;
  }
  return records;
}

// Reads a POSIX tar (ustar and pax, which is what `git archive` writes) without unpacking it.
// Every header checksum must hold, and a GNU header, a GNU extension or a size that only a pax
// record can hold stops the read.
export function listTarEntries(tar) {
  const entries = [];
  let offset = 0;
  let extended = null;
  let ended = false;
  while (offset + TAR_BLOCK <= tar.length) {
    const header = tar.subarray(offset, offset + TAR_BLOCK);
    if (isZeroFilled(header)) {
      ended = true;
      break;
    }
    let sum = 0;
    for (let index = 0; index < TAR_BLOCK; index += 1) {
      sum += index >= 148 && index < 156 ? 0x20 : header[index];
    }
    if (sum !== tarNumber(header.subarray(148, 156), 'checksum')) {
      throw new Error('Corrupt tar header: checksum mismatch.');
    }
    const size = tarNumber(header.subarray(124, 136), 'size');
    const start = offset + TAR_BLOCK;
    const end = start + size;
    if (end > tar.length) throw new Error('Truncated tar archive.');
    offset = start + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;

    const flag = header[156] === 0 ? '0' : String.fromCharCode(header[156]);
    if (flag === 'g' || flag === 'x') {
      const records = parsePaxRecords(tar.subarray(start, end));
      if (
        records.has('size') ||
        (flag === 'g' && (records.has('path') || records.has('linkpath')))
      ) {
        throw new Error('Unsupported pax header in tar archive.');
      }
      if (flag === 'x') {
        if (extended !== null) throw new Error('Malformed pax header in tar archive.');
        extended = records;
      }
      continue;
    }
    // Only a POSIX header has a name prefix at this offset. The old GNU header keeps other
    // fields there, so it is refused instead of being read as a path.
    if (header.subarray(257, 263).toString('latin1') !== 'ustar\0') {
      throw new Error('Unsupported tar header: not POSIX ustar.');
    }
    let name = tarText(header.subarray(0, 100));
    const prefix = tarText(header.subarray(345, 500));
    if (prefix !== '') name = `${prefix}/${name}`;
    if (extended?.has('path')) name = extended.get('path');
    extended = null;
    // Links, devices and pipes are named so that a caller can refuse them. Anything else, such
    // as a GNU long name, is not part of the format this reader accepts.
    const type =
      flag === '0' ? 'file' : flag === '5' ? 'directory' : '12346'.includes(flag) ? 'other' : null;
    if (type === null || (type === 'directory' && size !== 0)) {
      throw new Error(`Unsupported tar entry type ${printable(flag)}.`);
    }
    entries.push({ path: name, type, start, end: type === 'file' ? end : start });
  }
  if (extended !== null) throw new Error('Malformed pax header in tar archive.');
  if (!ended) throw new Error('The tar archive has no end marker.');
  if (!isZeroFilled(tar.subarray(offset))) {
    throw new Error('The tar archive has data after its end marker.');
  }
  return entries;
}

// Splits an entry name into its segments. An absolute path, a parent or empty segment, a
// backslash and a control character are refused wherever they are in the archive.
export function safeArchivePath(name) {
  const text = typeof name === 'string' ? name : '';
  const trimmed = text.endsWith('/') ? text.slice(0, -1) : text;
  const segments = trimmed.split('/');
  let plain = true;
  for (let index = 0; index < trimmed.length; index += 1) {
    const code = trimmed.charCodeAt(index);
    if (code < 0x20 || code === 0x7f || code === 0x5c) plain = false;
  }
  if (
    !plain ||
    trimmed.length === 0 ||
    trimmed.length > 4096 ||
    trimmed.startsWith('/') ||
    segments.some((segment) => segment === '' || segment === '.' || segment === '..')
  ) {
    throw new Error(`Refusing unsafe path in archive: ${printable(text)}`);
  }
  return segments;
}

// Chooses the regular files under the listed paths. A link or special entry there stops the
// install; an entry elsewhere in the archive is never written.
export function selectSnapshotFiles(tar, snapshot, version) {
  const root = `${snapshot.repo.split('/')[1]}-${version}`;
  const { limits } = snapshot;
  const listedFiles = new Set(snapshot.files);
  const perPath = new Map([...snapshot.directories, ...snapshot.files].map((path) => [path, 0]));
  const seen = new Set();
  const files = [];
  let bytes = 0;
  for (const entry of listTarEntries(tar)) {
    const segments = safeArchivePath(entry.path);
    if (segments[0] !== root) {
      throw new Error(`Refusing archive entry outside ${root}/: ${printable(entry.path)}`);
    }
    const rel = segments.slice(1).join('/');
    const owner = listedFiles.has(rel)
      ? rel
      : snapshot.directories.find((directory) => rel.startsWith(`${directory}/`));
    if (owner === undefined) continue;
    if (entry.type === 'directory' && owner !== rel) continue;
    if (entry.type !== 'file') {
      throw new Error(
        `Refusing an entry that is not a regular file in the ${snapshot.name} snapshot: ${printable(rel)}`
      );
    }
    const size = entry.end - entry.start;
    if (seen.has(rel)) {
      throw new Error(
        `Refusing duplicate entry in the ${snapshot.name} snapshot: ${printable(rel)}`
      );
    }
    seen.add(rel);
    bytes += size;
    if (size > limits.fileBytes || files.length >= limits.files || bytes > limits.bytes) {
      throw new Error(
        `The ${snapshot.name} snapshot is over its limit of ${limits.files} files, ${limits.bytes} bytes in all or ${limits.fileBytes} bytes in one file.`
      );
    }
    files.push({ rel, start: entry.start, end: entry.end });
    perPath.set(owner, perPath.get(owner) + 1);
  }
  const missing = [...perPath].filter(([, count]) => count === 0).map(([path]) => path);
  if (missing.length > 0) {
    throw new Error(
      `The ${snapshot.name} ${version} archive has no files for ${missing.join(', ')}. Review the layout of that release before changing the pin.`
    );
  }
  return { root, files, bytes };
}

// Unpacks the listed paths into a new directory beside `destDir`, then moves it into place, so a
// refused archive leaves nothing behind. Files are written by this process: no archive tool runs,
// no link is ever created, and modes never come from the archive.
export function extractTemplateSnapshot(archive, snapshot, version, destDir) {
  let tar;
  try {
    tar = gunzipSync(archive, { maxOutputLength: snapshot.limits.tarBytes });
  } catch (error) {
    throw new Error(
      `Could not unpack the ${snapshot.name} archive within ${snapshot.limits.tarBytes} bytes: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error }
    );
  }
  const plan = selectSnapshotFiles(tar, snapshot, version);
  mkdirSync(dirname(destDir), { recursive: true });
  const staging = mkdtempSync(join(dirname(destDir), `.${snapshot.dir}-`));
  try {
    let licenseSha256 = null;
    for (const file of plan.files) {
      const dest = join(staging, ...file.rel.split('/'));
      if (!dest.startsWith(staging + sep)) {
        throw new Error(`Refusing to write outside the snapshot directory: ${printable(file.rel)}`);
      }
      const data = tar.subarray(file.start, file.end);
      mkdirSync(dirname(dest), { recursive: true, mode: 0o755 });
      writeFileSync(dest, data, { flag: 'wx', mode: 0o644 });
      if (file.rel === snapshot.licenseFile) {
        licenseSha256 = createHash('sha256').update(data).digest('hex');
      }
    }
    chmodSync(staging, 0o755);
    rmSync(destDir, { recursive: true, force: true });
    renameSync(staging, destDir);
    return { files: plan.files.length, bytes: plan.bytes, licenseSha256 };
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  }
}

export async function installTemplateSnapshot(
  snapshot,
  { outDir, env = process.env, apiHeaders, downloadHeaders, fetchImpl = fetch }
) {
  const pin = resolveSnapshotPin(snapshot, env);
  const release = await fetchReleaseMetadata(
    snapshot.repo,
    pin.tag,
    apiHeaders,
    downloadHeaders,
    fetchImpl
  );
  if (release.tag_name !== pin.tag || release.draft === true || release.prerelease === true) {
    throw new Error(`${snapshot.name} ${pin.tag} is not a published stable release.`);
  }
  const archiveName = `${snapshot.repo.split('/')[1]}-${pin.version}.tar.gz`;
  const checksumAssets = (release.assets ?? []).filter(
    (entry) => typeof entry?.name === 'string' && CHECKSUM_ASSET_RE.test(entry.name)
  );
  if (checksumAssets.length !== 1) {
    throw new Error(
      `Expected exactly 1 checksums file in the ${snapshot.name} ${pin.tag} release, found ${checksumAssets.length}.`
    );
  }
  const published = await readReleaseChecksum(
    checksumAssets[0],
    archiveName,
    downloadHeaders,
    fetchImpl
  );
  if (published !== pin.sha256) {
    throw new Error(
      `${snapshot.sha256EnvVar} is ${pin.sha256}, but the ${snapshot.name} ${pin.tag} release publishes ${published} for ${archiveName}. Review the release before changing the pin.`
    );
  }

  const archiveUrl = buildSourceArchiveUrl(snapshot.repo, pin.tag);
  const response = await fetchWithRetry(
    archiveUrl,
    { headers: downloadHeaders },
    3,
    fetchImpl,
    (url) => assertSafeSourceArchiveUrl(url, snapshot.repo, pin.tag)
  );
  const archive = await readBodyCapped(response, snapshot.limits.archiveBytes, archiveName);
  const verifiedSha256 = verifyBufferSha256(
    archive,
    pin.sha256,
    `${snapshot.name} (${archiveName})`
  );
  const unpacked = extractTemplateSnapshot(
    archive,
    snapshot,
    pin.version,
    join(resolve(outDir), snapshot.dir)
  );
  console.log(
    `Installed ${snapshot.name} ${pin.tag} (${unpacked.files} files) sha256:${verifiedSha256.slice(0, 12)}...`
  );
  return [
    snapshot.name,
    {
      repo: snapshot.repo,
      tag: pin.tag,
      asset: archiveName,
      url: archiveUrl,
      sha256: verifiedSha256,
      license: snapshot.license,
      license_sha256: unpacked.licenseSha256,
      files: unpacked.files,
      bytes: unpacked.bytes,
      paths: [...snapshot.directories, ...snapshot.files],
    },
  ];
}

async function installScannerTool(
  tool,
  { arch, targetDir, workDir, env, apiHeaders, downloadHeaders, fetchImpl }
) {
  const requestedVersion = resolveToolVersion(tool, env);
  const release = await fetchToolRelease(
    tool,
    requestedVersion,
    apiHeaders,
    downloadHeaders,
    fetchImpl
  );
  const tag = String(release.tag_name ?? '');
  if (!tag) throw new Error(`Missing tag_name in release metadata for ${tool.repo}`);

  const asset = selectReleaseAsset(tool, release.assets, arch);
  const expectedSha256 = await resolveExpectedSha256(
    asset,
    release.assets,
    downloadHeaders,
    fetchImpl
  );

  const downloadUrl = assertSafeReleaseUrl(asset.browser_download_url);
  const binResp = await fetchWithRetry(downloadUrl, { headers: downloadHeaders }, 3, fetchImpl);
  const buffer = Buffer.from(await binResp.arrayBuffer());
  const verifiedSha256 = verifyBufferSha256(buffer, expectedSha256, `${tool.name} (${asset.name})`);

  const destBin = join(targetDir, tool.bin);
  if (tool.format === 'raw') {
    writeFileSync(destBin, buffer, { mode: 0o755 });
  } else {
    const archivePath = join(workDir, `${tool.name}-${asset.name}`);
    const extractDir = join(workDir, `${tool.name}-extract`);
    mkdirSync(extractDir, { recursive: true });
    writeFileSync(archivePath, buffer);
    if (tool.format === 'tar.gz') {
      execFileSync('tar', ['--no-same-owner', '-xzf', archivePath, '-C', extractDir], {
        stdio: 'pipe',
      });
    } else if (tool.format === 'zip') {
      execFileSync('unzip', ['-q', '-o', archivePath, '-d', extractDir], {
        stdio: 'pipe',
      });
    } else {
      throw new Error(`Unsupported archive format for ${tool.name}: ${tool.format}`);
    }
    const extractedBin = findBinaryRecursive(extractDir, tool.bin);
    if (!extractedBin) {
      throw new Error(`Could not locate binary ${tool.bin} inside ${asset.name}`);
    }
    copyFileSync(extractedBin, destBin);
    rmSync(extractDir, { recursive: true, force: true });
    rmSync(archivePath, { force: true });
  }
  chmodSync(destBin, 0o755);

  console.log(`Installed ${tool.name} ${tag} (${arch}) sha256:${verifiedSha256.slice(0, 12)}...`);
  return [
    tool.name,
    {
      repo: tool.repo,
      tag,
      asset: asset.name,
      url: downloadUrl,
      sha256: verifiedSha256,
      license: tool.license,
    },
  ];
}

// `only` names a subset of the binaries and snapshots, to check one item outside an image build.
// Its manifest is incomplete, and the scanner notice step refuses an incomplete manifest.
export async function installAllScannerTools({
  arch,
  outDir,
  env = process.env,
  fetchImpl = fetch,
  only = null,
}) {
  const normalizedArch = normalizeArch(arch);
  const targetDir = resolve(outDir);
  const known = [...SCANNER_TOOLS, ...SCANNER_TEMPLATE_SNAPSHOTS].map((item) => item.name);
  if (only !== null && (only.length === 0 || only.some((name) => !known.includes(name)))) {
    throw new Error(`--only takes names from this list: ${known.join(', ')}`);
  }
  const chosen = (item) => only === null || only.includes(item.name);
  // A missing or malformed version or pin stops the install before any download starts.
  for (const tool of SCANNER_TOOLS.filter(chosen)) resolveToolVersion(tool, env);
  for (const snapshot of SCANNER_TEMPLATE_SNAPSHOTS.filter(chosen)) {
    resolveSnapshotPin(snapshot, env);
  }
  mkdirSync(targetDir, { recursive: true });

  const token = readGithubToken(env);
  const apiHeaders = {
    accept: 'application/vnd.github+json',
    'user-agent': 'panoptes-scanner-installer',
    'x-github-api-version': '2022-11-28',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
  const downloadHeaders = {
    'user-agent': 'panoptes-scanner-installer',
  };

  const manifest = {
    schema_version: 1,
    arch: normalizedArch,
    generated_at: new Date().toISOString(),
    tools: {},
    templates: {},
  };

  const workDir = mkdtempSync(join(tmpdir(), 'panoptes-engines-'));
  try {
    const shared = { env, apiHeaders, downloadHeaders, fetchImpl };
    const [tools, templates] = await Promise.all([
      Promise.all(
        SCANNER_TOOLS.filter(chosen).map((tool) =>
          installScannerTool(tool, { ...shared, arch: normalizedArch, targetDir, workDir })
        )
      ),
      Promise.all(
        SCANNER_TEMPLATE_SNAPSHOTS.filter(chosen).map((snapshot) =>
          installTemplateSnapshot(snapshot, { ...shared, outDir: targetDir })
        )
      ),
    ]);

    for (const [name, entry] of tools) {
      manifest.tools[name] = entry;
    }
    for (const [name, entry] of templates) {
      manifest.templates[name] = entry;
    }

    writeFileSync(join(targetDir, 'versions.json'), JSON.stringify(manifest, null, 2) + '\n', {
      mode: 0o644,
    });
    return manifest;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

function parseCliArgs(argv) {
  let arch = process.arch === 'arm64' ? 'arm64' : 'amd64';
  let outDir = '/engines';
  let only = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') return { help: true };
    if (arg === '--arch' && argv[i + 1]) {
      arch = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      outDir = argv[++i];
    } else if (arg === '--only' && argv[i + 1]) {
      only = argv[++i].split(',').map((name) => name.trim());
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { help: false, arch, outDir, only };
}

if (isMainModule()) {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help) {
    console.log(
      'Usage: node scripts/install-scanner-tools.mjs --arch <amd64|arm64> --out <dir> [--only <name,...>]'
    );
  } else {
    void installAllScannerTools({ arch: args.arch, outDir: args.outDir, only: args.only }).catch(
      (error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = 1;
      }
    );
  }
}
