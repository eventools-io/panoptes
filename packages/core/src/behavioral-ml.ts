// Deterministic, zero-dependency pure-TypeScript inference runtime for the
// Panoptes Dual-Head Behavioral Intelligence Model.
//
// Head A: Calibrated Residual MLP Pattern Classifier
//         36 -> 96 -> Residual(96) -> 64 -> 12 (LayerNorm + GELU(tanh) + temperature scaling)
//         Includes exact analytical chain-rule backpropagation (Input x Gradient)
//         for top-5 feature attributions.
//
// Head B: Benign-Only Denoising Autoencoder
//         36 -> 48 -> 16 -> 48 -> 36 (LayerNorm + GELU(tanh))
//         Trained exclusively on benign operational windows (including 8 hard-negative
//         archetypes) to detect unseen / zero-day behavioral anomalies via calibrated
//         reconstruction MSE and per-feature residual breakdowns.
//
// Pure ASCII, zero filesystem/network/database side effects, safe against NaN,
// Infinity, missing values, and extreme out-of-range inputs.

import rawWeightsBundle from './behavioral-model-weights.json' with { type: 'json' };

export const BEHAVIORAL_FEATURE_NAMES = [
  'event_count_log1p',
  'window_duration_hours',
  'events_per_hour_log1p',
  'baseline_velocity_ratio',
  'baseline_mad_zscore',
  'peer_velocity_ratio',
  'has_baseline_history',
  'failure_ratio',
  'denied_ratio',
  'auth_failure_count_log1p',
  'distinct_actions_ratio',
  'action_entropy',
  'target_entropy',
  'distinct_targets_log1p',
  'distinct_networks_log1p',
  'distinct_countries_log1p',
  'distinct_asns_log1p',
  'distinct_user_agents_log1p',
  'novel_country_ratio',
  'novel_asn_ratio',
  'novel_network_ratio',
  'threat_list_hit_ratio',
  'circadian_anomaly_score',
  'off_hours_ratio',
  'inter_arrival_cv',
  'beaconing_regularity',
  'burstiness_fano',
  'impossible_travel_score',
  'markov_transition_surprise',
  'kill_chain_depth',
  'priv_action_ratio',
  'exfil_action_ratio',
  'persistence_action_ratio',
  'evasion_destructive_ratio',
  'is_privileged_actor',
  'cross_actor_campaign_signal',
] as const;

export type BehavioralFeatureName = (typeof BEHAVIORAL_FEATURE_NAMES)[number];

export const BEHAVIORAL_PATTERN_CLASSES = [
  'benign_routine',
  'credential_stuffing_spray',
  'impossible_travel_hijack',
  'privilege_escalation_chain',
  'data_exfiltration_staging',
  'lateral_token_abuse',
  'persistence_backdoor_install',
  'defense_evasion_tamper',
  'automated_scraping_beaconing',
  'supply_chain_deploy_abuse',
  'webhook_replay_flood',
  'insider_slow_burn_drift',
] as const;

export type BehavioralPatternClass = (typeof BEHAVIORAL_PATTERN_CLASSES)[number];

export type BehavioralFeatureMap = Readonly<Record<BehavioralFeatureName, number>>;

export type BehavioralFeatureVector =
  readonly number[] | Partial<Record<BehavioralFeatureName, number>>;

export interface BehavioralFeatureAttribution {
  readonly feature: BehavioralFeatureName;
  readonly index: number;
  readonly value: number;
  readonly standardized_value: number;
  /** Exact analytical Input x Gradient contribution toward log P(predicted_class). */
  readonly attribution: number;
  readonly abs_attribution: number;
  /** Signed standardized autoencoder residual (z_ae - z_ae_reconstructed). */
  readonly autoencoder_residual: number;
  /** Squared standardized autoencoder residual (z_ae - z_ae_reconstructed)^2. */
  readonly autoencoder_squared_error: number;
  readonly direction: 'elevated' | 'suppressed' | 'neutral';
}

export interface BehavioralMlPrediction {
  readonly model_version: string;
  readonly predicted_class: BehavioralPatternClass;
  readonly confidence: number;
  readonly benign_probability: number;
  readonly class_probabilities: Readonly<Record<BehavioralPatternClass, number>>;
  /** Integer composite anomaly score in [0, 100]. */
  readonly anomaly_score: number;
  /** Unrounded composite anomaly score in [0, 100]. */
  readonly raw_anomaly_score: number;
  /** Classifier non-benign score 100 * (1 - P(benign_routine)) in [0, 100]. */
  readonly classifier_anomaly_score: number;
  /** Calibrated benign-percentile autoencoder anomaly score in [0, 100]. */
  readonly autoencoder_anomaly_score: number;
  /** Raw mean squared reconstruction error over the 36 standardized benign features. */
  readonly autoencoder_error: number;
  /** True when reconstruction MSE reaches or exceeds validation benign p99.9. */
  readonly is_ood_anomaly: boolean;
  /** Top 5 MLP features by |Input x Gradient| attribution. */
  readonly top_attributions: readonly BehavioralFeatureAttribution[];
  /** Top 5 behavioral dimensions by benign autoencoder squared residual. */
  readonly top_anomaly_residuals: readonly BehavioralFeatureAttribution[];
  /** Per-feature analytical Input x Gradient attributions for all 36 features. */
  readonly feature_attributions: BehavioralFeatureMap;
  /** Per-feature squared autoencoder reconstruction residuals for all 36 features. */
  readonly feature_residuals: BehavioralFeatureMap;
  /** Sanitized and domain-clamped 36-element feature vector used for scoring. */
  readonly sanitized_features: readonly number[];
}

export interface BehavioralModelMetadata {
  readonly schema_version: number;
  readonly model_version: string;
  readonly weights_sha256: string;
  readonly trained_at: string;
  readonly feature_count: number;
  readonly class_count: number;
  readonly parameter_count: number;
  readonly classifier_parameters: number;
  readonly autoencoder_parameters: number;
  readonly classifier_architecture: string;
  readonly autoencoder_architecture: string;
  readonly temperature: number;
  readonly autoencoder_thresholds: {
    readonly p50: number;
    readonly p95: number;
    readonly p99: number;
    readonly p999: number;
  };
  readonly evaluation_summary: {
    readonly test_macro_f1: number;
    readonly test_accuracy: number;
    readonly test_ece_calibrated: number;
    readonly hard_negative_fpr: number;
    readonly ood_autoencoder_auroc: number;
    readonly ood_composite_auroc: number;
    readonly known_attack_autoencoder_auroc: number;
  };
}

interface EncodedTensor {
  readonly shape: readonly number[];
  readonly b64: string;
}

interface RawWeightsBundle {
  readonly schema_version: number;
  readonly model_version: string;
  readonly dtype: string;
  readonly layernorm_eps: number;
  readonly activation: string;
  readonly architecture: {
    readonly classifier: string;
    readonly autoencoder: string;
    readonly parameter_count: number;
    readonly classifier_parameters: number;
    readonly autoencoder_parameters: number;
  };
  readonly weights_sha256: string;
  readonly trained_at: string;
  readonly feature_names: readonly string[];
  readonly pattern_classes: readonly string[];
  readonly feature_bounds: {
    readonly min: readonly number[];
    readonly max: readonly number[];
    readonly default: readonly number[];
  };
  readonly normalization: {
    readonly classifier: {
      readonly mean: readonly number[];
      readonly std: readonly number[];
      readonly z_clip: number;
    };
    readonly autoencoder: {
      readonly mean: readonly number[];
      readonly std: readonly number[];
      readonly z_clip: number;
    };
  };
  readonly calibration: {
    readonly temperature: number;
    readonly autoencoder_p50: number;
    readonly autoencoder_p95: number;
    readonly autoencoder_p99: number;
    readonly autoencoder_p999: number;
    readonly composite_noisy_or_ae_weight: number;
    readonly composite_noisy_or_blend: number;
    readonly composite_ae_base_blend: number;
  };
  readonly evaluation_summary: {
    readonly test_macro_f1: number;
    readonly test_accuracy: number;
    readonly test_ece_calibrated: number;
    readonly hard_negative_fpr: number;
    readonly ood_autoencoder_auroc: number;
    readonly ood_composite_auroc: number;
    readonly known_attack_autoencoder_auroc: number;
  };
  readonly weights: {
    readonly classifier: {
      readonly fc_in_w: EncodedTensor;
      readonly fc_in_b: EncodedTensor;
      readonly ln_in_w: EncodedTensor;
      readonly ln_in_b: EncodedTensor;
      readonly fc_res1_w: EncodedTensor;
      readonly fc_res1_b: EncodedTensor;
      readonly ln_res1_w: EncodedTensor;
      readonly ln_res1_b: EncodedTensor;
      readonly fc_res2_w: EncodedTensor;
      readonly fc_res2_b: EncodedTensor;
      readonly ln_res2_w: EncodedTensor;
      readonly ln_res2_b: EncodedTensor;
      readonly fc_mid_w: EncodedTensor;
      readonly fc_mid_b: EncodedTensor;
      readonly ln_mid_w: EncodedTensor;
      readonly ln_mid_b: EncodedTensor;
      readonly fc_out_w: EncodedTensor;
      readonly fc_out_b: EncodedTensor;
    };
    readonly autoencoder: {
      readonly enc1_w: EncodedTensor;
      readonly enc1_b: EncodedTensor;
      readonly enc1_ln_w: EncodedTensor;
      readonly enc1_ln_b: EncodedTensor;
      readonly enc2_w: EncodedTensor;
      readonly enc2_b: EncodedTensor;
      readonly enc2_ln_w: EncodedTensor;
      readonly enc2_ln_b: EncodedTensor;
      readonly dec1_w: EncodedTensor;
      readonly dec1_b: EncodedTensor;
      readonly dec1_ln_w: EncodedTensor;
      readonly dec1_ln_b: EncodedTensor;
      readonly dec2_w: EncodedTensor;
      readonly dec2_b: EncodedTensor;
    };
  };
}

interface DecodedRuntime {
  readonly modelVersion: string;
  readonly lnEps: number;
  readonly featureMin: Float64Array;
  readonly featureMax: Float64Array;
  readonly featureDefault: Float64Array;
  readonly clsMean: Float64Array;
  readonly clsStd: Float64Array;
  readonly clsZClip: number;
  readonly aeMean: Float64Array;
  readonly aeStd: Float64Array;
  readonly aeZClip: number;
  readonly temperature: number;
  readonly aeP50: number;
  readonly aeP95: number;
  readonly aeP99: number;
  readonly aeP999: number;
  readonly noisyOrAeWeight: number;
  readonly noisyOrBlend: number;
  readonly aeBaseBlend: number;
  readonly cls: {
    readonly fcInW: Float32Array;
    readonly fcInB: Float32Array;
    readonly lnInW: Float32Array;
    readonly lnInB: Float32Array;
    readonly fcRes1W: Float32Array;
    readonly fcRes1B: Float32Array;
    readonly lnRes1W: Float32Array;
    readonly lnRes1B: Float32Array;
    readonly fcRes2W: Float32Array;
    readonly fcRes2B: Float32Array;
    readonly lnRes2W: Float32Array;
    readonly lnRes2B: Float32Array;
    readonly fcMidW: Float32Array;
    readonly fcMidB: Float32Array;
    readonly lnMidW: Float32Array;
    readonly lnMidB: Float32Array;
    readonly fcOutW: Float32Array;
    readonly fcOutB: Float32Array;
  };
  readonly ae: {
    readonly enc1W: Float32Array;
    readonly enc1B: Float32Array;
    readonly enc1LnW: Float32Array;
    readonly enc1LnB: Float32Array;
    readonly enc2W: Float32Array;
    readonly enc2B: Float32Array;
    readonly enc2LnW: Float32Array;
    readonly enc2LnB: Float32Array;
    readonly dec1W: Float32Array;
    readonly dec1B: Float32Array;
    readonly dec1LnW: Float32Array;
    readonly dec1LnB: Float32Array;
    readonly dec2W: Float32Array;
    readonly dec2B: Float32Array;
  };
  readonly metadata: BehavioralModelMetadata;
}

const BUNDLE: RawWeightsBundle = rawWeightsBundle;

export const BEHAVIORAL_MODEL_VERSION: string = BUNDLE.model_version;

const NUM_FEATURES = BEHAVIORAL_FEATURE_NAMES.length;
const NUM_CLASSES = BEHAVIORAL_PATTERN_CLASSES.length;
const SQRT_2_OVER_PI = Math.sqrt(2 / Math.PI);
const GELU_COEFF = 0.044715;

// RFC 4648 base64 lookup table for zero-dependency cross-runtime decoding.
const BASE64_LOOKUP = new Int16Array(128).fill(-1);
{
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  for (let i = 0; i < alphabet.length; i++) {
    BASE64_LOOKUP[alphabet.charCodeAt(i)] = i;
  }
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  const len = b64.length;
  if (len === 0) return new Uint8Array(0);
  if (len % 4 !== 0) {
    throw new Error('Invalid base64 tensor length in behavioral model weights.');
  }
  let pad = 0;
  if (b64.charCodeAt(len - 1) === 61) pad++;
  if (b64.charCodeAt(len - 2) === 61) pad++;
  const outLen = (len / 4) * 3 - pad;
  const out = new Uint8Array(outLen);

  let outIdx = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = b64.charCodeAt(i);
    const c1 = b64.charCodeAt(i + 1);
    const c2 = b64.charCodeAt(i + 2);
    const c3 = b64.charCodeAt(i + 3);

    const v0 = c0 < 128 ? (BASE64_LOOKUP[c0] ?? -1) : -1;
    const v1 = c1 < 128 ? (BASE64_LOOKUP[c1] ?? -1) : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? (BASE64_LOOKUP[c2] ?? -1) : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? (BASE64_LOOKUP[c3] ?? -1) : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error('Invalid base64 character in behavioral model weights.');
    }

    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function decodeFloat32Tensor(tensor: EncodedTensor, expectedLen: number): Float32Array {
  const bytes = decodeBase64ToBytes(tensor.b64);
  if (bytes.byteLength !== expectedLen * 4) {
    throw new Error(
      `Tensor byte length mismatch: expected ${expectedLen * 4}, got ${bytes.byteLength}.`
    );
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = new Float32Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = view.getFloat32(i * 4, true);
  }
  return out;
}

function toFloat64Array(values: readonly number[], expectedLen: number): Float64Array {
  if (values.length !== expectedLen) {
    throw new Error(`Expected vector of length ${expectedLen}, got ${values.length}.`);
  }
  const out = new Float64Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = values[i] ?? 0;
  }
  return out;
}

let cachedRuntime: DecodedRuntime | null = null;

function getRuntime(): DecodedRuntime {
  if (cachedRuntime !== null) return cachedRuntime;

  if (BUNDLE.feature_names.length !== NUM_FEATURES) {
    throw new Error('Behavioral model bundle feature_names length mismatch.');
  }
  for (let i = 0; i < NUM_FEATURES; i++) {
    if (BUNDLE.feature_names[i] !== BEHAVIORAL_FEATURE_NAMES[i]) {
      throw new Error(`Behavioral model feature contract mismatch at index ${i}.`);
    }
  }
  if (BUNDLE.pattern_classes.length !== NUM_CLASSES) {
    throw new Error('Behavioral model bundle pattern_classes length mismatch.');
  }
  for (let i = 0; i < NUM_CLASSES; i++) {
    if (BUNDLE.pattern_classes[i] !== BEHAVIORAL_PATTERN_CLASSES[i]) {
      throw new Error(`Behavioral model pattern class mismatch at index ${i}.`);
    }
  }

  const c = BUNDLE.weights.classifier;
  const a = BUNDLE.weights.autoencoder;

  const metadata: BehavioralModelMetadata = Object.freeze({
    schema_version: BUNDLE.schema_version,
    model_version: BUNDLE.model_version,
    weights_sha256: BUNDLE.weights_sha256,
    trained_at: BUNDLE.trained_at,
    feature_count: NUM_FEATURES,
    class_count: NUM_CLASSES,
    parameter_count: BUNDLE.architecture.parameter_count,
    classifier_parameters: BUNDLE.architecture.classifier_parameters,
    autoencoder_parameters: BUNDLE.architecture.autoencoder_parameters,
    classifier_architecture: BUNDLE.architecture.classifier,
    autoencoder_architecture: BUNDLE.architecture.autoencoder,
    temperature: BUNDLE.calibration.temperature,
    autoencoder_thresholds: Object.freeze({
      p50: BUNDLE.calibration.autoencoder_p50,
      p95: BUNDLE.calibration.autoencoder_p95,
      p99: BUNDLE.calibration.autoencoder_p99,
      p999: BUNDLE.calibration.autoencoder_p999,
    }),
    evaluation_summary: Object.freeze({
      test_macro_f1: BUNDLE.evaluation_summary.test_macro_f1,
      test_accuracy: BUNDLE.evaluation_summary.test_accuracy,
      test_ece_calibrated: BUNDLE.evaluation_summary.test_ece_calibrated,
      hard_negative_fpr: BUNDLE.evaluation_summary.hard_negative_fpr,
      ood_autoencoder_auroc: BUNDLE.evaluation_summary.ood_autoencoder_auroc,
      ood_composite_auroc: BUNDLE.evaluation_summary.ood_composite_auroc,
      known_attack_autoencoder_auroc: BUNDLE.evaluation_summary.known_attack_autoencoder_auroc,
    }),
  });

  cachedRuntime = {
    modelVersion: BUNDLE.model_version,
    lnEps: BUNDLE.layernorm_eps,
    featureMin: toFloat64Array(BUNDLE.feature_bounds.min, NUM_FEATURES),
    featureMax: toFloat64Array(BUNDLE.feature_bounds.max, NUM_FEATURES),
    featureDefault: toFloat64Array(BUNDLE.feature_bounds.default, NUM_FEATURES),
    clsMean: toFloat64Array(BUNDLE.normalization.classifier.mean, NUM_FEATURES),
    clsStd: toFloat64Array(BUNDLE.normalization.classifier.std, NUM_FEATURES),
    clsZClip: BUNDLE.normalization.classifier.z_clip,
    aeMean: toFloat64Array(BUNDLE.normalization.autoencoder.mean, NUM_FEATURES),
    aeStd: toFloat64Array(BUNDLE.normalization.autoencoder.std, NUM_FEATURES),
    aeZClip: BUNDLE.normalization.autoencoder.z_clip,
    temperature: BUNDLE.calibration.temperature,
    aeP50: BUNDLE.calibration.autoencoder_p50,
    aeP95: BUNDLE.calibration.autoencoder_p95,
    aeP99: BUNDLE.calibration.autoencoder_p99,
    aeP999: BUNDLE.calibration.autoencoder_p999,
    noisyOrAeWeight: BUNDLE.calibration.composite_noisy_or_ae_weight,
    noisyOrBlend: BUNDLE.calibration.composite_noisy_or_blend,
    aeBaseBlend: BUNDLE.calibration.composite_ae_base_blend,
    cls: {
      fcInW: decodeFloat32Tensor(c.fc_in_w, 96 * 36),
      fcInB: decodeFloat32Tensor(c.fc_in_b, 96),
      lnInW: decodeFloat32Tensor(c.ln_in_w, 96),
      lnInB: decodeFloat32Tensor(c.ln_in_b, 96),
      fcRes1W: decodeFloat32Tensor(c.fc_res1_w, 96 * 96),
      fcRes1B: decodeFloat32Tensor(c.fc_res1_b, 96),
      lnRes1W: decodeFloat32Tensor(c.ln_res1_w, 96),
      lnRes1B: decodeFloat32Tensor(c.ln_res1_b, 96),
      fcRes2W: decodeFloat32Tensor(c.fc_res2_w, 96 * 96),
      fcRes2B: decodeFloat32Tensor(c.fc_res2_b, 96),
      lnRes2W: decodeFloat32Tensor(c.ln_res2_w, 96),
      lnRes2B: decodeFloat32Tensor(c.ln_res2_b, 96),
      fcMidW: decodeFloat32Tensor(c.fc_mid_w, 64 * 96),
      fcMidB: decodeFloat32Tensor(c.fc_mid_b, 64),
      lnMidW: decodeFloat32Tensor(c.ln_mid_w, 64),
      lnMidB: decodeFloat32Tensor(c.ln_mid_b, 64),
      fcOutW: decodeFloat32Tensor(c.fc_out_w, 12 * 64),
      fcOutB: decodeFloat32Tensor(c.fc_out_b, 12),
    },
    ae: {
      enc1W: decodeFloat32Tensor(a.enc1_w, 48 * 36),
      enc1B: decodeFloat32Tensor(a.enc1_b, 48),
      enc1LnW: decodeFloat32Tensor(a.enc1_ln_w, 48),
      enc1LnB: decodeFloat32Tensor(a.enc1_ln_b, 48),
      enc2W: decodeFloat32Tensor(a.enc2_w, 16 * 48),
      enc2B: decodeFloat32Tensor(a.enc2_b, 16),
      enc2LnW: decodeFloat32Tensor(a.enc2_ln_w, 16),
      enc2LnB: decodeFloat32Tensor(a.enc2_ln_b, 16),
      dec1W: decodeFloat32Tensor(a.dec1_w, 48 * 16),
      dec1B: decodeFloat32Tensor(a.dec1_b, 48),
      dec1LnW: decodeFloat32Tensor(a.dec1_ln_w, 48),
      dec1LnB: decodeFloat32Tensor(a.dec1_ln_b, 48),
      dec2W: decodeFloat32Tensor(a.dec2_w, 36 * 48),
      dec2B: decodeFloat32Tensor(a.dec2_b, 36),
    },
    metadata,
  };

  return cachedRuntime;
}

// ---------------------------------------------------------------------------
// Core Mathematical Primitives (Forward & Exact Analytical Backprop)
// ---------------------------------------------------------------------------

function clamp(v: number, lo: number, hi: number): number {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

function linearForward(
  x: Float64Array,
  w: Float32Array,
  b: Float32Array,
  outDim: number,
  inDim: number
): Float64Array {
  const y = new Float64Array(outDim);
  for (let o = 0; o < outDim; o++) {
    let acc = b[o] ?? 0;
    const rowOffset = o * inDim;
    for (let i = 0; i < inDim; i++) {
      acc += (w[rowOffset + i] ?? 0) * (x[i] ?? 0);
    }
    y[o] = acc;
  }
  return y;
}

function linearBackwardInput(
  dy: Float64Array,
  w: Float32Array,
  outDim: number,
  inDim: number
): Float64Array {
  const dx = new Float64Array(inDim);
  for (let o = 0; o < outDim; o++) {
    const gradOut = dy[o] ?? 0;
    const rowOffset = o * inDim;
    for (let i = 0; i < inDim; i++) {
      dx[i] = (dx[i] ?? 0) + gradOut * (w[rowOffset + i] ?? 0);
    }
  }
  return dx;
}

interface LayerNormCache {
  readonly out: Float64Array;
  readonly xhat: Float64Array;
  readonly invStd: number;
}

function layerNormForward(
  x: Float64Array,
  gamma: Float32Array,
  beta: Float32Array,
  eps: number
): LayerNormCache {
  const dim = x.length;
  let mean = 0;
  for (let i = 0; i < dim; i++) {
    mean += x[i] ?? 0;
  }
  mean /= dim;

  let variance = 0;
  for (let i = 0; i < dim; i++) {
    const diff = (x[i] ?? 0) - mean;
    variance += diff * diff;
  }
  variance /= dim;

  const invStd = 1 / Math.sqrt(variance + eps);
  const xhat = new Float64Array(dim);
  const out = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const h = ((x[i] ?? 0) - mean) * invStd;
    xhat[i] = h;
    out[i] = (gamma[i] ?? 1) * h + (beta[i] ?? 0);
  }
  return { out, xhat, invStd };
}

function layerNormBackwardInput(
  dy: Float64Array,
  xhat: Float64Array,
  invStd: number,
  gamma: Float32Array
): Float64Array {
  const dim = dy.length;
  let meanG = 0;
  let meanGXhat = 0;
  const g = new Float64Array(dim);

  for (let i = 0; i < dim; i++) {
    const gi = (dy[i] ?? 0) * (gamma[i] ?? 1);
    g[i] = gi;
    meanG += gi;
    meanGXhat += gi * (xhat[i] ?? 0);
  }
  meanG /= dim;
  meanGXhat /= dim;

  const dx = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    dx[i] = invStd * ((g[i] ?? 0) - meanG - (xhat[i] ?? 0) * meanGXhat);
  }
  return dx;
}

function geluTanhForward(x: Float64Array): Float64Array {
  const dim = x.length;
  const out = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const xi = x[i] ?? 0;
    const u = SQRT_2_OVER_PI * (xi + GELU_COEFF * xi * xi * xi);
    out[i] = 0.5 * xi * (1 + Math.tanh(u));
  }
  return out;
}

function geluTanhBackward(dy: Float64Array, x: Float64Array): Float64Array {
  const dim = dy.length;
  const dx = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const xi = x[i] ?? 0;
    const x2 = xi * xi;
    const u = SQRT_2_OVER_PI * (xi + GELU_COEFF * x2 * xi);
    const t = Math.tanh(u);
    const duDx = SQRT_2_OVER_PI * (1 + 3 * GELU_COEFF * x2);
    const dGelu = 0.5 * (1 + t) + 0.5 * xi * (1 - t * t) * duDx;
    dx[i] = (dy[i] ?? 0) * dGelu;
  }
  return dx;
}

function softmaxCalibrated(logits: Float64Array, temperature: number): Float64Array {
  const dim = logits.length;
  const invT = 1 / Math.max(temperature, 1e-6);
  let maxVal = -Infinity;
  const scaled = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const v = (logits[i] ?? 0) * invT;
    scaled[i] = v;
    if (v > maxVal) maxVal = v;
  }

  let sumExp = 0;
  const probs = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    const e = Math.exp((scaled[i] ?? 0) - maxVal);
    probs[i] = e;
    sumExp += e;
  }
  const invSum = sumExp > 0 ? 1 / sumExp : 1 / dim;
  for (let i = 0; i < dim; i++) {
    probs[i] = (probs[i] ?? 0) * invSum;
  }
  return probs;
}

function calibrateAutoencoderScore(mse: number, p95: number, p99: number, p999: number): number {
  const m = mse > 0 && Number.isFinite(mse) ? mse : 0;
  const eps = 1e-9;
  if (m <= p95) {
    return 30 * (m / Math.max(p95, eps));
  }
  if (m <= p99) {
    return 30 + 20 * ((m - p95) / Math.max(p99 - p95, eps));
  }
  if (m <= p999) {
    return 50 + 25 * ((m - p99) / Math.max(p999 - p99, eps));
  }
  const scale = Math.max(p999 - p95, 0.25);
  return 75 + 25 * (1 - Math.exp(-(m - p999) / scale));
}

function sanitizeFeatures(features: BehavioralFeatureVector, rt: DecodedRuntime): Float64Array {
  const out = new Float64Array(NUM_FEATURES);
  const arr: readonly unknown[] | null = Array.isArray(features) ? features : null;
  const record =
    arr === null && features !== null && typeof features === 'object'
      ? (features as Partial<Record<BehavioralFeatureName, unknown>>)
      : null;

  for (let i = 0; i < NUM_FEATURES; i++) {
    const name = BEHAVIORAL_FEATURE_NAMES[i];
    const rawVal: unknown =
      arr !== null ? arr[i] : name !== undefined && record !== null ? record[name] : undefined;
    const finiteVal =
      typeof rawVal === 'number' && Number.isFinite(rawVal) ? rawVal : (rt.featureDefault[i] ?? 0);
    out[i] = clamp(finiteVal, rt.featureMin[i] ?? 0, rt.featureMax[i] ?? 1);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Return immutable metadata, calibration thresholds, and evaluation metrics for the bundled model. */
export function getBehavioralModelMetadata(): BehavioralModelMetadata {
  return getRuntime().metadata;
}

/**
 * Deterministically score a 36-feature behavioral telemetry vector using both:
 *  - Head A (Calibrated Residual MLP classifier + exact analytical Input x Gradient attributions)
 *  - Head B (Benign-Only Denoising Autoencoder + per-feature reconstruction residuals)
 */
export function scoreBehavioralFeatures(features: BehavioralFeatureVector): BehavioralMlPrediction {
  const rt = getRuntime();
  const sanitized = sanitizeFeatures(features, rt);

  // Standardize inputs separately for Head A (all-class) and Head B (benign-only).
  const zCls = new Float64Array(NUM_FEATURES);
  const zAe = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    const x = sanitized[i] ?? 0;
    zCls[i] = clamp((x - (rt.clsMean[i] ?? 0)) / (rt.clsStd[i] ?? 1), -rt.clsZClip, rt.clsZClip);
    zAe[i] = clamp((x - (rt.aeMean[i] ?? 0)) / (rt.aeStd[i] ?? 1), -rt.aeZClip, rt.aeZClip);
  }

  // ---- Head A: Forward pass (36 -> 96 -> Residual(96) -> 64 -> 12) ----
  const c = rt.cls;
  const u0 = linearForward(zCls, c.fcInW, c.fcInB, 96, NUM_FEATURES);
  const ln0 = layerNormForward(u0, c.lnInW, c.lnInB, rt.lnEps);
  const h0 = geluTanhForward(ln0.out);

  const u1 = linearForward(h0, c.fcRes1W, c.fcRes1B, 96, 96);
  const ln1 = layerNormForward(u1, c.lnRes1W, c.lnRes1B, rt.lnEps);
  const a1 = geluTanhForward(ln1.out);
  const u2 = linearForward(a1, c.fcRes2W, c.fcRes2B, 96, 96);
  const s2 = new Float64Array(96);
  for (let i = 0; i < 96; i++) {
    s2[i] = (h0[i] ?? 0) + (u2[i] ?? 0);
  }
  const ln2 = layerNormForward(s2, c.lnRes2W, c.lnRes2B, rt.lnEps);
  const h1 = ln2.out;

  const u3 = linearForward(h1, c.fcMidW, c.fcMidB, 64, 96);
  const ln3 = layerNormForward(u3, c.lnMidW, c.lnMidB, rt.lnEps);
  const h2 = geluTanhForward(ln3.out);

  const logits = linearForward(h2, c.fcOutW, c.fcOutB, NUM_CLASSES, 64);
  const probs = softmaxCalibrated(logits, rt.temperature);

  let predIdx = 0;
  let predProb = probs[0] ?? 0;
  for (let k = 1; k < NUM_CLASSES; k++) {
    const pk = probs[k] ?? 0;
    if (pk > predProb) {
      predProb = pk;
      predIdx = k;
    }
  }

  // ---- Head A: Exact analytical backward pass for d(log P(predIdx)) / dzCls ----
  const dLogits = new Float64Array(NUM_CLASSES);
  const invTemp = 1 / Math.max(rt.temperature, 1e-6);
  for (let k = 0; k < NUM_CLASSES; k++) {
    dLogits[k] = ((k === predIdx ? 1 : 0) - (probs[k] ?? 0)) * invTemp;
  }

  const dH2 = linearBackwardInput(dLogits, c.fcOutW, NUM_CLASSES, 64);
  const dLn3Out = geluTanhBackward(dH2, ln3.out);
  const dU3 = layerNormBackwardInput(dLn3Out, ln3.xhat, ln3.invStd, c.lnMidW);
  const dH1 = linearBackwardInput(dU3, c.fcMidW, 64, 96);

  const dS2 = layerNormBackwardInput(dH1, ln2.xhat, ln2.invStd, c.lnRes2W);
  const dA1 = linearBackwardInput(dS2, c.fcRes2W, 96, 96);
  const dLn1Out = geluTanhBackward(dA1, ln1.out);
  const dU1 = layerNormBackwardInput(dLn1Out, ln1.xhat, ln1.invStd, c.lnRes1W);
  const dH0Branch = linearBackwardInput(dU1, c.fcRes1W, 96, 96);

  const dH0 = new Float64Array(96);
  for (let i = 0; i < 96; i++) {
    dH0[i] = (dS2[i] ?? 0) + (dH0Branch[i] ?? 0);
  }

  const dLn0Out = geluTanhBackward(dH0, ln0.out);
  const dU0 = layerNormBackwardInput(dLn0Out, ln0.xhat, ln0.invStd, c.lnInW);
  const dZCls = linearBackwardInput(dU0, c.fcInW, 96, NUM_FEATURES);

  // ---- Head B: Benign-Only Denoising Autoencoder (36 -> 48 -> 16 -> 48 -> 36) ----
  const a = rt.ae;
  const e1 = geluTanhForward(
    layerNormForward(
      linearForward(zAe, a.enc1W, a.enc1B, 48, NUM_FEATURES),
      a.enc1LnW,
      a.enc1LnB,
      rt.lnEps
    ).out
  );
  const latent = geluTanhForward(
    layerNormForward(linearForward(e1, a.enc2W, a.enc2B, 16, 48), a.enc2LnW, a.enc2LnB, rt.lnEps)
      .out
  );
  const d1 = geluTanhForward(
    layerNormForward(
      linearForward(latent, a.dec1W, a.dec1B, 48, 16),
      a.dec1LnW,
      a.dec1LnB,
      rt.lnEps
    ).out
  );
  const recon = linearForward(d1, a.dec2W, a.dec2B, NUM_FEATURES, 48);

  let mseSum = 0;
  const signedResiduals = new Float64Array(NUM_FEATURES);
  const sqResiduals = new Float64Array(NUM_FEATURES);
  for (let i = 0; i < NUM_FEATURES; i++) {
    const diff = (zAe[i] ?? 0) - (recon[i] ?? 0);
    const sq = diff * diff;
    signedResiduals[i] = diff;
    sqResiduals[i] = sq;
    mseSum += sq;
  }
  const aeMse = mseSum / NUM_FEATURES;
  const aeScore = clamp(calibrateAutoencoderScore(aeMse, rt.aeP95, rt.aeP99, rt.aeP999), 0, 100);

  // ---- Composite Anomaly Score ----
  const benignProb = clamp(probs[0] ?? 0, 0, 1);
  const pCls = clamp(1 - benignProb, 0, 1);
  const clsScore = 100 * pCls;
  const pAeExcess = clamp((aeScore - 50) / 50, 0, 1);
  const noisyOr = 1 - (1 - pCls) * (1 - rt.noisyOrAeWeight * pAeExcess);
  const rawAnomalyScore = clamp(
    100 * (rt.noisyOrBlend * noisyOr + rt.aeBaseBlend * (aeScore / 100)),
    0,
    100
  );
  const anomalyScore = clamp(Math.floor(rawAnomalyScore + 0.5), 0, 100);

  // ---- Assemble Structured Attributions & Class Map ----
  const allAttributions: BehavioralFeatureAttribution[] = [];
  const featureAttributions = {} as Record<BehavioralFeatureName, number>;
  const featureResiduals = {} as Record<BehavioralFeatureName, number>;
  const sanitizedArr: number[] = [];

  for (let i = 0; i < NUM_FEATURES; i++) {
    const feature = BEHAVIORAL_FEATURE_NAMES[i];
    if (feature === undefined) continue;
    const value = sanitized[i] ?? 0;
    const zVal = zCls[i] ?? 0;
    const attr = (dZCls[i] ?? 0) * zVal;
    const signedRes = signedResiduals[i] ?? 0;
    const sqRes = sqResiduals[i] ?? 0;
    const direction: 'elevated' | 'suppressed' | 'neutral' =
      zVal > 0.25 ? 'elevated' : zVal < -0.25 ? 'suppressed' : 'neutral';

    sanitizedArr.push(value);
    featureAttributions[feature] = attr;
    featureResiduals[feature] = sqRes;
    allAttributions.push({
      feature,
      index: i,
      value,
      standardized_value: zVal,
      attribution: attr,
      abs_attribution: Math.abs(attr),
      autoencoder_residual: signedRes,
      autoencoder_squared_error: sqRes,
      direction,
    });
  }

  const topAttributions = [...allAttributions]
    .sort((x, y) => y.abs_attribution - x.abs_attribution || x.index - y.index)
    .slice(0, 5);

  const topAnomalyResiduals = [...allAttributions]
    .sort((x, y) => y.autoencoder_squared_error - x.autoencoder_squared_error || x.index - y.index)
    .slice(0, 5);

  const classProbs = {} as Record<BehavioralPatternClass, number>;
  for (let k = 0; k < NUM_CLASSES; k++) {
    const cname = BEHAVIORAL_PATTERN_CLASSES[k];
    if (cname === undefined) continue;
    classProbs[cname] = probs[k] ?? 0;
  }

  const predictedClass = BEHAVIORAL_PATTERN_CLASSES[predIdx] ?? 'benign_routine';

  return {
    model_version: rt.modelVersion,
    predicted_class: predictedClass,
    confidence: predProb,
    benign_probability: benignProb,
    class_probabilities: classProbs,
    anomaly_score: anomalyScore,
    raw_anomaly_score: rawAnomalyScore,
    classifier_anomaly_score: clsScore,
    autoencoder_anomaly_score: aeScore,
    autoencoder_error: aeMse,
    is_ood_anomaly: aeMse >= rt.aeP999,
    top_attributions: topAttributions,
    top_anomaly_residuals: topAnomalyResiduals,
    feature_attributions: featureAttributions,
    feature_residuals: featureResiduals,
    sanitized_features: sanitizedArr,
  };
}
