// Relabel the hash-verified license sections with the exact resolved scanner binary identities
// and the pinned template snapshot. Ordinary desk/development notices stay deterministic and never
// resolve scanner releases.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCANNER_NOTICE_PROVENANCE,
  SCANNER_TEMPLATE_NOTICE_PROVENANCE,
  templateNoticeLabel,
} from './scanner-notices-data.mjs';
import { isCommand } from './entrypoint.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

function reviewRequired(engine, tag) {
  return new Error(
    `Unreviewed scanner release ${engine} ${JSON.stringify(tag)}. Review the exact upstream LICENSE and NOTICE for this tag, update scripts/scanner-notices-data.mjs and third-party/scanner hash pins, then rebuild.`
  );
}

function snapshotReviewRequired(snapshot, tag) {
  return new Error(
    `Unreviewed scanner template snapshot ${snapshot} ${JSON.stringify(tag)}. Review the exact upstream LICENSE and the archive layout for this tag, add the tag with the SHA-256 of its source archive to scripts/scanner-notices-data.mjs, then rebuild.`
  );
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// The verbatim license and notice texts of one entry, each checked against its reviewed hash.
function reviewedTexts(entry, directory) {
  return entry.files.map((file) => {
    const text = readFileSync(join(directory, 'third-party/scanner', file.name), 'utf8').replace(
      /\r\n/g,
      '\n'
    );
    if (createHash('sha256').update(text).digest('hex') !== file.sha256)
      throw new Error(`Review third-party/scanner/${file.name} against the approved releases.`);
    return text.trim();
  });
}

// Replaces the one baseline section of an entry with its resolved label and provenance.
function relabel(output, entry, baseline, label, provenance, texts) {
  const block = [baseline, ...texts].join('\n\n');
  if (output.indexOf(block) < 0 || output.indexOf(block) !== output.lastIndexOf(block))
    throw new Error(
      `The base NOTICE must contain exactly one verified ${entry.name} license section; run node scripts/notices.mjs first.`
    );
  return output.replace(block, () => [label, provenance.join('\n'), ...texts].join('\n\n'));
}

export function renderScannerNotices(input, manifest, directory = root) {
  if (!isRecord(manifest) || !isRecord(manifest.tools))
    throw new Error('The scanner version manifest must contain its resolved tools map.');
  if (!isRecord(manifest.templates))
    throw new Error(
      'The scanner version manifest must contain its template snapshots map; rebuild it with scripts/install-scanner-tools.mjs.'
    );
  const expected = new Set(SCANNER_NOTICE_PROVENANCE.map((engine) => engine.name));
  for (const name of Object.keys(manifest.tools)) {
    if (!expected.has(name)) throw reviewRequired(name, manifest.tools[name]?.tag);
  }
  const expectedSnapshots = new Set(
    SCANNER_TEMPLATE_NOTICE_PROVENANCE.map((snapshot) => snapshot.name)
  );
  for (const name of Object.keys(manifest.templates)) {
    if (!expectedSnapshots.has(name))
      throw snapshotReviewRequired(name, manifest.templates[name]?.tag);
  }
  let output = input;
  for (const engine of SCANNER_NOTICE_PROVENANCE) {
    const resolved = manifest.tools[engine.name];
    if (!isRecord(resolved) || typeof resolved.tag !== 'string')
      throw new Error(
        `Missing resolved tag for scanner engine ${engine.name}; rebuild the complete scanner version manifest.`
      );
    if (!engine.reviewedTags.includes(resolved.tag))
      throw reviewRequired(engine.name, resolved.tag);
    if (
      resolved.repo !== engine.repo ||
      resolved.license !== engine.license ||
      typeof resolved.sha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(resolved.sha256)
    )
      throw new Error(
        `Invalid resolved release identity or digest for scanner engine ${engine.name}.`
      );
    output = relabel(
      output,
      engine,
      `${engine.name}@${engine.baselineVersion} (${engine.license})`,
      `${engine.name}@${resolved.tag.replace(/^v/, '')} (${engine.license})`,
      [
        `Reviewed release: https://github.com/${engine.repo}/releases/tag/${resolved.tag}`,
        `Release asset SHA-256: ${resolved.sha256}`,
      ],
      reviewedTexts(engine, directory)
    );
  }
  // A snapshot is pinned, not resolved: its archive digest and its own LICENSE.md must be the
  // reviewed ones, not merely well formed.
  for (const snapshot of SCANNER_TEMPLATE_NOTICE_PROVENANCE) {
    const resolved = manifest.templates[snapshot.name];
    if (!isRecord(resolved) || typeof resolved.tag !== 'string')
      throw new Error(
        `Missing resolved tag for scanner template snapshot ${snapshot.name}; rebuild the complete scanner version manifest.`
      );
    if (!Object.hasOwn(snapshot.reviewedArchives, resolved.tag))
      throw snapshotReviewRequired(snapshot.name, resolved.tag);
    if (
      resolved.repo !== snapshot.repo ||
      resolved.license !== snapshot.license ||
      resolved.sha256 !== snapshot.reviewedArchives[resolved.tag] ||
      resolved.license_sha256 !== snapshot.files[0].sha256 ||
      !Number.isSafeInteger(resolved.files) ||
      resolved.files < 1
    )
      throw new Error(
        `Invalid resolved release identity or digest for scanner template snapshot ${snapshot.name}.`
      );
    output = relabel(
      output,
      snapshot,
      templateNoticeLabel(snapshot, snapshot.baselineVersion),
      templateNoticeLabel(snapshot, resolved.tag.replace(/^v/, '')),
      [
        `Reviewed release: https://github.com/${snapshot.repo}/releases/tag/${resolved.tag}`,
        `Source archive SHA-256: ${resolved.sha256}`,
        `Bundled files: ${resolved.files}`,
      ],
      reviewedTexts(snapshot, directory)
    );
  }
  return output;
}

function main(args) {
  const usage =
    'Usage: node scripts/scanner-notices.mjs --manifest <versions.json> --input <NOTICE.txt> --output <scanner-NOTICE.txt>';
  const options = new Map();
  if (args.length !== 6) throw new Error(usage);
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index];
    if (
      !['--manifest', '--input', '--output'].includes(key) ||
      options.has(key) ||
      !args[index + 1]
    )
      throw new Error(usage);
    options.set(key, args[index + 1]);
  }
  const manifest = JSON.parse(readFileSync(options.get('--manifest'), 'utf8'));
  const input = readFileSync(options.get('--input'), 'utf8');
  // Complete all identity, license and input validation before replacing an existing artifact.
  const output = renderScannerNotices(input, manifest);
  writeFileSync(options.get('--output'), output, { mode: 0o644 });
  console.log(
    `Generated scanner notices for ${SCANNER_NOTICE_PROVENANCE.length} reviewed release tags and ${SCANNER_TEMPLATE_NOTICE_PROVENANCE.length} reviewed template snapshot.`
  );
}

if (isCommand(import.meta)) main(process.argv.slice(2));
