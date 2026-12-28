# Panoptes Behavioral Intelligence ML Model Card

## Model Overview

- **Model version**: `panoptes-behavioral-v1.0.0`
- **License**: MIT
- **Runtime artifact**: `packages/core/src/behavioral-model-weights.json` (~192 KB pure-ASCII JSON, IEEE-754 little-endian float32 base64 tensors)
- **Inference runtime**: `packages/core/src/behavioral-ml.ts` (zero external runtime dependencies, pure TypeScript, deterministic)
- **Training pipeline**: `scripts/ml/train_behavioral_model.py` (portable PyTorch `--device cuda|cpu`, deterministic seed `20261228`)
- **Weights integrity SHA-256**: `ac2de3eb961782b03d0c58ee752a33908f9329843a6dec6be15f6b19056dc4c0`
- **Total parameters**: `35,232` (`29,868` classifier + `5,364` benign-only denoising autoencoder)

## Intended Use & Deterministic-First Guarantees

This model augments Panoptes's deterministic behavioral pattern and statistical anomaly engine (`packages/core/src/behavioral-patterns.ts`) with offline, sub-millisecond multi-class behavioral pattern classification, calibrated probability estimation, analytical feature attributions, and out-of-distribution (OOD) zero-day anomaly scoring.

Non-negotiable Panoptes operating invariants:

1. **Deterministic-first, offline-only execution**: All inference runs locally inside `@panoptes/core` using pure TypeScript arithmetic over bundled static weights. Zero external network calls, zero LLM calls, zero Python runtime dependencies, and zero paid API fallbacks.
2. **Assistive signal, never an automated verdict**: Model predictions, composite anomaly scores (`0..100`), and feature attributions surface as reviewable investigative signals alongside deterministic rules and statistical diagnostics. Human operators remain responsible for triage and response decisions.
3. **Untrusted data preservation**: Telemetry inputs are treated as untrusted data; feature inputs are strictly sanitized and domain-clamped before standardization so NaN, Infinity, missing fields, or adversarial out-of-range values cannot crash or destabilize scoring.
4. **Strictly defensive posture**: Covers defensive account, token, workflow, and posture anomaly detection only.

## Dual-Head Architecture

Both heads use `LayerNorm(eps=1e-5)` and `GELU(approximate='tanh')` for exact numerical parity between PyTorch and pure TypeScript (`< 1e-5` absolute tolerance on probabilities, reconstruction MSE, calibrated scores, and analytical attributions).

### Head A: Calibrated Residual MLP Pattern Classifier (`29,868` parameters)

```text
Input x (36) -> Domain Clamp -> All-Class Z-Score Standardize (clip [-10, 10])
  -> Linear(36, 96) -> LayerNorm(96) -> GELU(tanh)                [h0]
  -> Residual Block:
       h0 -> Linear(96, 96) -> LayerNorm(96) -> GELU(tanh) -> Linear(96, 96) -> (+ h0) -> LayerNorm(96)  [h1]
  -> Linear(96, 64) -> LayerNorm(64) -> GELU(tanh)                [h2]
  -> Linear(64, 12)                                               [logits]
  -> Temperature Scaling (logits / T, T = 0.77049) -> Softmax     [12 calibrated probabilities]
```

- **Explainability**: Pure TypeScript executes an exact analytical chain-rule backward pass of `log P(predicted_class)` with respect to the standardized input vector `z`, computing `attribution[i] = (d log P(c_hat) / d z[i]) * z[i]` for all 36 features and surfacing the top-5 features by `|attribution|`.

### Head B: Benign-Only Denoising Autoencoder (`5,364` parameters)

```text
Input x (36) -> Domain Clamp -> Benign-Only Z-Score Standardize (std floor 0.08, clip [-10, 10])
  -> Encoder: Linear(36, 48) -> LayerNorm(48) -> GELU(tanh) -> Linear(48, 16) -> LayerNorm(16) -> GELU(tanh)
  -> Decoder: Linear(16, 48) -> LayerNorm(48) -> GELU(tanh) -> Linear(48, 36)
  -> Reconstruction MSE = mean((z_ae - z_ae_hat)^2)
```

- Trained **exclusively** on benign operational windows (ordinary routine users plus all 8 hard-negative benign operational archetypes) using denoising corruption (Gaussian jitter `sigma=0.16` + 7% random feature masking).
- Calibrated on held-out benign validation MSE percentiles (`p50 = 0.10331`, `p95 = 0.23697`, `p99 = 0.34907`, `p999 = 0.53174`) into a monotonic `[0, 100]` autoencoder anomaly score (`<= 30` up to `p95`, `<= 50` up to `p99`, `<= 75` up to `p999`, exponentially saturating toward `100` above `p999`).
- Flags `is_ood_anomaly = true` whenever reconstruction MSE reaches or exceeds validation benign `p99.9` and returns per-feature squared residuals plus the top-5 anomalous dimensions.

### Composite Anomaly Score (`0..100`)

Combines calibrated classifier non-benign probability `p_cls = 1 - P(benign_routine)` with excess benign-percentile autoencoder anomaly `p_ae_excess = clamp((ae_score - 50) / 50, 0, 1)`:

```text
noisy_or  = 1 - (1 - p_cls) * (1 - 0.90 * p_ae_excess)
raw_score = 100 * (0.88 * noisy_or + 0.12 * (ae_score / 100))
score     = clamp(round(raw_score), 0, 100)
```

This keeps 99% of benign operational windows (including hard-negative archetypes) at low composite scores while guaranteeing that unseen zero-day anomalies exceeding benign `p99.9` still produce high composite anomaly scores (`75..100`) even if Head A assigns high benign probability.

## Shared 36-Feature Vector Contract

| Index | Feature Name                  | Domain Bounds | Safe Default |
| ----- | ----------------------------- | ------------- | ------------ |
| 0     | `event_count_log1p`           | `[0, 14]`     | `0`          |
| 1     | `window_duration_hours`       | `[0.01, 168]` | `1`          |
| 2     | `events_per_hour_log1p`       | `[0, 12]`     | `0`          |
| 3     | `baseline_velocity_ratio`     | `[0, 50]`     | `1`          |
| 4     | `baseline_mad_zscore`         | `[-5, 25]`    | `0`          |
| 5     | `peer_velocity_ratio`         | `[0, 50]`     | `1`          |
| 6     | `has_baseline_history`        | `[0, 1]`      | `0`          |
| 7     | `failure_ratio`               | `[0, 1]`      | `0`          |
| 8     | `denied_ratio`                | `[0, 1]`      | `0`          |
| 9     | `auth_failure_count_log1p`    | `[0, 12]`     | `0`          |
| 10    | `distinct_actions_ratio`      | `[0, 1]`      | `0`          |
| 11    | `action_entropy`              | `[0, 1]`      | `0`          |
| 12    | `target_entropy`              | `[0, 1]`      | `0`          |
| 13    | `distinct_targets_log1p`      | `[0, 12]`     | `0`          |
| 14    | `distinct_networks_log1p`     | `[0, 10]`     | `0`          |
| 15    | `distinct_countries_log1p`    | `[0, 6]`      | `0`          |
| 16    | `distinct_asns_log1p`         | `[0, 8]`      | `0`          |
| 17    | `distinct_user_agents_log1p`  | `[0, 8]`      | `0`          |
| 18    | `novel_country_ratio`         | `[0, 1]`      | `0`          |
| 19    | `novel_asn_ratio`             | `[0, 1]`      | `0`          |
| 20    | `novel_network_ratio`         | `[0, 1]`      | `0`          |
| 21    | `threat_list_hit_ratio`       | `[0, 1]`      | `0`          |
| 22    | `circadian_anomaly_score`     | `[0, 1]`      | `0`          |
| 23    | `off_hours_ratio`             | `[0, 1]`      | `0`          |
| 24    | `inter_arrival_cv`            | `[0, 5]`      | `1`          |
| 25    | `beaconing_regularity`        | `[0, 1]`      | `0`          |
| 26    | `burstiness_fano`             | `[0, 30]`     | `1`          |
| 27    | `impossible_travel_score`     | `[0, 1]`      | `0`          |
| 28    | `markov_transition_surprise`  | `[0, 1]`      | `0`          |
| 29    | `kill_chain_depth`            | `[0, 1]`      | `0`          |
| 30    | `priv_action_ratio`           | `[0, 1]`      | `0`          |
| 31    | `exfil_action_ratio`          | `[0, 1]`      | `0`          |
| 32    | `persistence_action_ratio`    | `[0, 1]`      | `0`          |
| 33    | `evasion_destructive_ratio`   | `[0, 1]`      | `0`          |
| 34    | `is_privileged_actor`         | `[0, 1]`      | `0`          |
| 35    | `cross_actor_campaign_signal` | `[0, 1]`      | `0`          |

## Training Dataset & Procedure

- **Hardware**: NVIDIA GeForce RTX 5070 GPU workstation (PyTorch `2.11.0+cu128`, total wall time `33.62s`).
- **Dataset scale**: `180,020` synthetic labeled behavioral windows (`70%` train = `126,014`, `15%` val = `27,003`, `15%` held-out test = `27,003`), stratified across all 20 sub-populations:
  - `72,000` `benign_routine` windows (`24,000` ordinary routine users + `6,000` each across 8 hard-negative benign operational archetypes with 15% operational stress tails).
  - `108,020` malicious pattern windows (`9,820` each across 11 attack classes), incorporating cold-start actors (`has_baseline_history = 0`), partial GeoIP/ASN telemetry dropout, continuous sensor jitter, 14% attenuated/stealthy benign-boundary blends, and 12% multi-tactic neighboring-attack blends.
- **Unseen OOD evaluation benchmark**: `5,000` windows (`1,000` each across 5 novel zero-day families never seen during Head A or Head B training).
- **Zero leakage**: Both feature standardizers were fit strictly on the training split; temperature scaling and autoencoder percentile calibration were fit strictly on the validation split; all reported metrics below are measured on the untouched held-out test and unseen OOD splits.
- **Optimization**:
  - Head A: `AdamW(lr=2.5e-3, weight_decay=3e-4)`, cosine schedule over `45` epochs (best checkpoint epoch `32`), benign class weight `1.35`, label smoothing `0.01`, post-hoc L-BFGS temperature scaling (`T = 0.77049`).
  - Head B: `AdamW(lr=3.0e-3, weight_decay=1e-4)`, cosine schedule over `60` epochs (best checkpoint epoch `59`), trained solely on `50,400` benign training windows.

## Held-Out Evaluation Metrics

### Headline Summary

| Metric                                               | Result                | Quality Gate |
| ---------------------------------------------------- | --------------------- | ------------ |
| Held-out Test Macro-F1 (12 classes)                  | `0.9980`              | `>= 0.94`    |
| Held-out Test Weighted F1                            | `0.9987`              | -            |
| Held-out Test Accuracy                               | `0.9987`              | -            |
| Calibration ECE (uncalibrated -> temperature-scaled) | `0.00696 -> 0.00043`  | `< 0.03`     |
| Hard-Negative Benign Classifier FPR (7,200 windows)  | `0.00%`               | `< 2.00%`    |
| Hard-Negative Benign Composite `>= 50` FPR           | `0.06%` (`4 / 7,200`) | `< 2.00%`    |
| Ordinary Benign Classifier FPR (3,600 windows)       | `0.00%`               | `< 2.00%`    |
| Head B Benign-Only AE Known-Attack AUROC             | `0.9995`              | -            |
| Head B Benign-Only AE OOD Zero-Day AUROC             | `1.0000`              | -            |
| Composite Anomaly Score OOD Zero-Day AUROC           | `1.0000`              | -            |

### Per-Class Held-Out Test Performance (`27,003` windows)

| Pattern Class                  | Precision | Recall   | F1       | Support  |
| ------------------------------ | --------- | -------- | -------- | -------- |
| `benign_routine`               | `1.0000`  | `1.0000` | `1.0000` | `10,800` |
| `credential_stuffing_spray`    | `0.9993`  | `0.9980` | `0.9986` | `1,473`  |
| `impossible_travel_hijack`     | `0.9986`  | `0.9952` | `0.9969` | `1,473`  |
| `privilege_escalation_chain`   | `0.9966`  | `0.9973` | `0.9969` | `1,473`  |
| `data_exfiltration_staging`    | `0.9973`  | `0.9980` | `0.9976` | `1,473`  |
| `lateral_token_abuse`          | `0.9953`  | `0.9980` | `0.9966` | `1,473`  |
| `persistence_backdoor_install` | `0.9973`  | `0.9986` | `0.9980` | `1,473`  |
| `defense_evasion_tamper`       | `0.9980`  | `1.0000` | `0.9990` | `1,473`  |
| `automated_scraping_beaconing` | `0.9980`  | `0.9993` | `0.9986` | `1,473`  |
| `supply_chain_deploy_abuse`    | `0.9980`  | `0.9932` | `0.9956` | `1,473`  |
| `webhook_replay_flood`         | `0.9993`  | `1.0000` | `0.9997` | `1,473`  |
| `insider_slow_burn_drift`      | `0.9980`  | `0.9980` | `0.9980` | `1,473`  |

### Hard-Negative Benign Operational Archetypes (`7,200` held-out windows)

| Benign Operational Archetype | Count | Classifier FPR | Composite `>= 50` FPR | Mean Anomaly Score | Mean AE MSE |
| ---------------------------- | ----- | -------------- | --------------------- | ------------------ | ----------- |
| `ci_release_bot`             | `900` | `0.00%`        | `0.00%`               | `1.79`             | `0.1133`    |
| `traveling_executive`        | `900` | `0.00%`        | `0.33%`               | `4.43`             | `0.2045`    |
| `oncall_maintenance_admin`   | `900` | `0.00%`        | `0.00%`               | `2.00`             | `0.1267`    |
| `finance_monthend_exporter`  | `900` | `0.00%`        | `0.00%`               | `1.54`             | `0.0966`    |
| `noisy_webhook_retries`      | `900` | `0.00%`        | `0.00%`               | `1.55`             | `0.0979`    |
| `healthcheck_poller`         | `900` | `0.00%`        | `0.00%`               | `1.21`             | `0.0755`    |
| `power_engineer`             | `900` | `0.00%`        | `0.11%`               | `1.91`             | `0.1137`    |
| `multi_region_saas_user`     | `900` | `0.00%`        | `0.00%`               | `2.27`             | `0.1371`    |

### Out-of-Distribution (OOD) Zero-Day Evaluation (`5,000` unseen windows vs `10,800` test benign)

| Unseen Zero-Day Family                  | Count   | AE AUROC | Flag Rate (`>= p99`) | Flag Rate (`>= p99.9`) | Mean AE MSE | Mean Anomaly Score |
| --------------------------------------- | ------- | -------- | -------------------- | ---------------------- | ----------- | ------------------ |
| `ood_ai_agent_tool_loop_runaway`        | `1,000` | `1.0000` | `100.00%`            | `100.00%`              | `6.2987`    | `100.00`           |
| `ood_cryptomining_control_plane_hijack` | `1,000` | `1.0000` | `100.00%`            | `100.00%`              | `12.4224`   | `99.99`            |
| `ood_session_fixation_shadow_admin`     | `1,000` | `1.0000` | `100.00%`            | `100.00%`              | `8.6687`    | `100.00`           |
| `ood_distributed_low_rate_recon_swarm`  | `1,000` | `1.0000` | `100.00%`            | `100.00%`              | `11.8115`   | `100.00`           |
| `ood_stealth_token_minting_drift`       | `1,000` | `1.0000` | `100.00%`            | `100.00%`              | `2.9563`    | `99.99`            |

## PyTorch-to-TypeScript Numerical Parity & Runtime Performance

Verified across 16 diverse PyTorch reference vectors covering ordinary benign, hard-negative archetypes, all 11 attack classes, and OOD zero-days in `packages/core/src/behavioral-ml.test.ts`:

- **Predicted class agreement**: `16 / 16` (`100%`)
- **Max absolute probability difference (all 12 classes)**: `1.94e-7` (gate `< 1e-5`)
- **Max absolute analytical attribution difference (all 36 features vs `torch.autograd`)**: `1.30e-6` (gate `< 1e-5`)
- **Max absolute autoencoder MSE difference**: `4.18e-7` (gate `< 1e-5`)
- **Max absolute autoencoder anomaly score difference (`0..100` scale)**: `4.79e-6` (gate `< 1e-5`)
- **Average pure-TypeScript inference latency** (forward Head A + analytical backprop Head A + forward Head B + attribution ranking): `~0.10 ms` per window (gate `< 1.0 ms`)

## Limitations & Operational Guidance

1. **Synthetic training distribution**: All training, validation, test, and OOD metrics are measured on synthetic behavioral telemetry generated from domain-modeled distributions rather than private customer logs. Real-world deployments exhibit organization-specific baselines, seasonal spikes, and custom automation patterns that can differ from synthetic priors; held-out synthetic F1 (`0.9980`) should not be interpreted as a guaranteed real-world precision/recall rate.
2. **Cold-start windows**: When `has_baseline_history = 0`, baseline velocity, MAD z-score, novel network/ASN/country ratios, and circadian anomaly default to neutral values (`1.0` or `0.0`). Stealthy drift attacks such as `insider_slow_burn_drift` rely heavily on baseline history and naturally carry lower sensitivity on brand-new accounts until 90-day baselines populate.
3. **Adversarial mimicry**: A patient adversary who stays strictly inside an actor's normal hours, corporate network, target entropy, and baseline velocity can evade single-window behavioral anomaly scoring. Always combine behavioral ML signals with deterministic detection rules, least-privilege IAM, MFA, and human case investigation.
4. **Local retraining**: Operators with labeled internal telemetry can adapt or retrain both heads offline without changing the TypeScript runtime by running:

```bash
python3 scripts/ml/train_behavioral_model.py \
  --device cuda \
  --output packages/core/src/behavioral-model-weights.json
```

Use `--device cpu` when training on CPU-only machines.
