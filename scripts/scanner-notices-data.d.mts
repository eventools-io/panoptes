export interface ScannerNoticeFile {
  name: string;
  sha256: string;
}

export interface ScannerNoticeProvenance {
  name: string;
  repo: string;
  baselineVersion: string;
  license: string;
  reviewedTags: readonly string[];
  files: readonly ScannerNoticeFile[];
}

export interface ScannerTemplateNoticeProvenance {
  name: string;
  repo: string;
  baselineVersion: string;
  license: string;
  /** Reviewed release tag to the SHA-256 of its source archive. */
  reviewedArchives: Readonly<Record<string, string>>;
  files: readonly ScannerNoticeFile[];
}

export const SCANNER_NOTICE_PROVENANCE: readonly ScannerNoticeProvenance[];
export const SCANNER_TEMPLATE_NOTICE_PROVENANCE: readonly ScannerTemplateNoticeProvenance[];
export function templateNoticeLabel(
  snapshot: Pick<ScannerTemplateNoticeProvenance, 'name' | 'license'>,
  version: string
): string;
