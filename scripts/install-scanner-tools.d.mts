export interface ScannerToolSpec {
  name: string;
  bin: string;
  repo: string;
  envVar: string;
  license: string;
  format: 'raw' | 'tar.gz' | 'zip';
  patterns: { amd64: RegExp; arm64: RegExp };
}

export interface ReleaseAsset {
  name: string;
  browser_download_url: string;
  digest?: string | null;
  state?: string;
}

export interface TemplateSnapshotSpec {
  name: string;
  repo: string;
  versionEnvVar: string;
  sha256EnvVar: string;
  license: string;
  licenseFile: string;
  dir: string;
  directories: readonly string[];
  files: readonly string[];
  limits: {
    archiveBytes: number;
    tarBytes: number;
    files: number;
    bytes: number;
    fileBytes: number;
  };
}

export interface TarEntry {
  path: string;
  type: 'file' | 'directory' | 'other';
  start: number;
  end: number;
}

export interface TemplateSnapshotManifestEntry {
  repo: string;
  tag: string;
  asset: string;
  url: string;
  sha256: string;
  license: string;
  license_sha256: string | null;
  files: number;
  bytes: number;
  paths: string[];
}

export interface ScannerToolManifestEntry {
  repo: string;
  tag: string;
  asset: string;
  url: string;
  sha256: string;
  license: string;
}

export interface ScannerVersionsManifest {
  schema_version: 1;
  arch: 'amd64' | 'arm64';
  generated_at: string;
  tools: Record<string, ScannerToolManifestEntry>;
  templates: Record<string, TemplateSnapshotManifestEntry>;
}

type Env = Readonly<Record<string, string | undefined>>;

export const SCANNER_TOOLS: readonly ScannerToolSpec[];
export const SCANNER_TEMPLATE_SNAPSHOTS: readonly TemplateSnapshotSpec[];
export function normalizeArch(raw: string): 'amd64' | 'arm64';
export function resolveToolVersion(
  tool: ScannerToolSpec,
  env?: Readonly<Record<string, string | undefined>>
): string;
export function buildReleaseApiUrl(repo: string, version: string): string;
export function assertSafeReleaseUrl(rawUrl: string): string;
export function selectReleaseAsset(
  tool: ScannerToolSpec,
  assets: readonly ReleaseAsset[],
  arch: 'amd64' | 'arm64'
): ReleaseAsset;
export function parseApiDigest(digest: unknown): string | null;
export function parseChecksumFile(text: string, assetName: string): string | null;
export function verifyBufferSha256(buffer: Buffer, expectedHex: string, label: string): string;
export function fetchWithRetry(
  url: string,
  init?: RequestInit,
  attempts?: number,
  fetchImpl?: typeof fetch,
  validate?: ((rawUrl: string) => string) | null
): Promise<Response>;
export function fetchReleaseMetadata(
  repo: string,
  requestedVersion: string,
  apiHeaders: Readonly<Record<string, string>>,
  downloadHeaders: Readonly<Record<string, string>>,
  fetchImpl?: typeof fetch
): Promise<{ tag_name: string; assets: ReleaseAsset[] }>;
export function fetchToolRelease(
  tool: ScannerToolSpec,
  requestedVersion: string,
  apiHeaders: Readonly<Record<string, string>>,
  downloadHeaders: Readonly<Record<string, string>>,
  fetchImpl?: typeof fetch,
  now?: number
): Promise<{ tag_name: string; assets: ReleaseAsset[] }>;
export function resolveSnapshotPin(
  snapshot: TemplateSnapshotSpec,
  env?: Env
): { tag: string; version: string; sha256: string };
export function buildSourceArchiveUrl(repo: string, tag: string): string;
export function assertSafeSourceArchiveUrl(rawUrl: string, repo: string, tag: string): string;
export function listTarEntries(tar: Buffer): TarEntry[];
export function safeArchivePath(name: string): string[];
export function selectSnapshotFiles(
  tar: Buffer,
  snapshot: TemplateSnapshotSpec,
  version: string
): { root: string; files: { rel: string; start: number; end: number }[]; bytes: number };
export function extractTemplateSnapshot(
  archive: Buffer,
  snapshot: TemplateSnapshotSpec,
  version: string,
  destDir: string
): { files: number; bytes: number; licenseSha256: string | null };
export function installTemplateSnapshot(
  snapshot: TemplateSnapshotSpec,
  options: {
    outDir: string;
    env?: Env;
    apiHeaders: Readonly<Record<string, string>>;
    downloadHeaders: Readonly<Record<string, string>>;
    fetchImpl?: typeof fetch;
  }
): Promise<[string, TemplateSnapshotManifestEntry]>;
export function installAllScannerTools(options: {
  arch: string;
  outDir: string;
  env?: Env;
  fetchImpl?: typeof fetch;
  only?: readonly string[] | null;
}): Promise<ScannerVersionsManifest>;
