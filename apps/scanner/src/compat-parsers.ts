// Exports the exact CLI argument builders and report parsers for all 10 external scanner
// binaries so `scripts/scanner-live-compat.mjs` can validate upstream binary releases
// inside the built scanner container against Panoptes's real runtime parsers. The last export
// covers katana and the nuclei template runs of the authorized red-team lanes.
export { opengrepArgs, OPENGREP_OK_CODES, parseOpengrepReport } from './code/opengrep.js';
export { gitleaksArgs, parseGitleaksReport } from './code/gitleaks.js';
export { kingfisherArgs, parseKingfisherReport } from './thirdparty/kingfisher.js';
export { trivyFsArgs, parseTrivyReport } from './thirdparty/trivy.js';
export { syftArgs, parseSyftSbom } from './thirdparty/syft.js';
export { osvScannerArgs, parseOsvReport } from './thirdparty/osv.js';
export { zizmorArgs, parseZizmorReport } from './thirdparty/zizmor.js';
export { actionlintArgs, parseActionlintReport } from './thirdparty/actionlint.js';
export { buildNucleiPassiveArgs, parseNucleiPassiveOutput } from './thirdparty/nuclei-passive.js';
export {
  katanaArgs,
  katanaConfig,
  nucleiActiveArgs,
  parseKatanaOutput,
  parseNucleiActiveOutput,
  TEMPLATE_PROFILE_DIRECTORIES,
} from './redteam/tool-formats.js';
