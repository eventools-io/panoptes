#!/usr/bin/env python3
"""
Panoptes Behavioral Intelligence Dual-Head ML Training Pipeline (MIT License).

Trains two lightweight, deterministic-first neural heads on a 36-feature
behavioral telemetry vector and exports compact pure-ASCII IEEE-754 float32
weights for zero-dependency TypeScript inference in @panoptes/core:

  Head A - Calibrated Residual MLP Pattern Classifier
           36 -> 96 -> Residual(96) -> 64 -> 12 (LayerNorm + GELU(tanh))
           Post-hoc temperature scaling on held-out validation split.

  Head B - Benign-Only Denoising Autoencoder
           36 -> 48 -> 16 -> 48 -> 36 (LayerNorm + GELU(tanh))
           Trained exclusively on diverse benign operational windows (including
           8 hard-negative operational archetypes with stress tails) for
           zero-day / OOD anomaly detection and per-feature residual attribution.

Usage:
  python3 scripts/ml/train_behavioral_model.py \
      --device cuda \
      --output packages/core/src/behavioral-model-weights.json \
      --parity-out /tmp/parity_vectors.json \
      --metrics-out /tmp/metrics_summary.json
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import math
import os
import time
from typing import Any

import numpy as np
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

MODEL_VERSION = "panoptes-behavioral-v1.0.0"

# Exact shared 36-feature contract matching packages/core/src/behavioral-ml.ts
# and packages/core/src/behavioral-patterns.ts.
BEHAVIORAL_FEATURE_NAMES: tuple[str, ...] = (
    "event_count_log1p",           # 0
    "window_duration_hours",       # 1
    "events_per_hour_log1p",       # 2
    "baseline_velocity_ratio",     # 3
    "baseline_mad_zscore",         # 4
    "peer_velocity_ratio",         # 5
    "has_baseline_history",        # 6
    "failure_ratio",               # 7
    "denied_ratio",                # 8
    "auth_failure_count_log1p",    # 9
    "distinct_actions_ratio",      # 10
    "action_entropy",              # 11
    "target_entropy",              # 12
    "distinct_targets_log1p",      # 13
    "distinct_networks_log1p",     # 14
    "distinct_countries_log1p",    # 15
    "distinct_asns_log1p",         # 16
    "distinct_user_agents_log1p",  # 17
    "novel_country_ratio",         # 18
    "novel_asn_ratio",             # 19
    "novel_network_ratio",         # 20
    "threat_list_hit_ratio",       # 21
    "circadian_anomaly_score",     # 22
    "off_hours_ratio",             # 23
    "inter_arrival_cv",            # 24
    "beaconing_regularity",        # 25
    "burstiness_fano",             # 26
    "impossible_travel_score",     # 27
    "markov_transition_surprise",  # 28
    "kill_chain_depth",            # 29
    "priv_action_ratio",           # 30
    "exfil_action_ratio",          # 31
    "persistence_action_ratio",    # 32
    "evasion_destructive_ratio",   # 33
    "is_privileged_actor",         # 34
    "cross_actor_campaign_signal", # 35
)

BEHAVIORAL_PATTERN_CLASSES: tuple[str, ...] = (
    "benign_routine",                # 0
    "credential_stuffing_spray",     # 1
    "impossible_travel_hijack",      # 2
    "privilege_escalation_chain",    # 3
    "data_exfiltration_staging",     # 4
    "lateral_token_abuse",           # 5
    "persistence_backdoor_install",  # 6
    "defense_evasion_tamper",        # 7
    "automated_scraping_beaconing",  # 8
    "supply_chain_deploy_abuse",     # 9
    "webhook_replay_flood",          # 10
    "insider_slow_burn_drift",       # 11
)

HARD_NEGATIVE_ARCHETYPES: tuple[str, ...] = (
    "ci_release_bot",
    "traveling_executive",
    "oncall_maintenance_admin",
    "finance_monthend_exporter",
    "noisy_webhook_retries",
    "healthcheck_poller",
    "power_engineer",
    "multi_region_saas_user",
)

OOD_ZERO_DAY_FAMILIES: tuple[str, ...] = (
    "ood_ai_agent_tool_loop_runaway",
    "ood_cryptomining_control_plane_hijack",
    "ood_session_fixation_shadow_admin",
    "ood_distributed_low_rate_recon_swarm",
    "ood_stealth_token_minting_drift",
)

# Domain clamping bounds and safe sanitization defaults per feature index.
FEATURE_BOUNDS: tuple[tuple[float, float, float], ...] = (
    # (min, max, safe_default)
    (0.0, 14.0, 0.0),    # 0 event_count_log1p
    (0.01, 168.0, 1.0),  # 1 window_duration_hours
    (0.0, 12.0, 0.0),    # 2 events_per_hour_log1p
    (0.0, 50.0, 1.0),    # 3 baseline_velocity_ratio
    (-5.0, 25.0, 0.0),   # 4 baseline_mad_zscore
    (0.0, 50.0, 1.0),    # 5 peer_velocity_ratio
    (0.0, 1.0, 0.0),     # 6 has_baseline_history
    (0.0, 1.0, 0.0),     # 7 failure_ratio
    (0.0, 1.0, 0.0),     # 8 denied_ratio
    (0.0, 12.0, 0.0),    # 9 auth_failure_count_log1p
    (0.0, 1.0, 0.0),     # 10 distinct_actions_ratio
    (0.0, 1.0, 0.0),     # 11 action_entropy
    (0.0, 1.0, 0.0),     # 12 target_entropy
    (0.0, 12.0, 0.0),    # 13 distinct_targets_log1p
    (0.0, 10.0, 0.0),    # 14 distinct_networks_log1p
    (0.0, 6.0, 0.0),     # 15 distinct_countries_log1p
    (0.0, 8.0, 0.0),     # 16 distinct_asns_log1p
    (0.0, 8.0, 0.0),     # 17 distinct_user_agents_log1p
    (0.0, 1.0, 0.0),     # 18 novel_country_ratio
    (0.0, 1.0, 0.0),     # 19 novel_asn_ratio
    (0.0, 1.0, 0.0),     # 20 novel_network_ratio
    (0.0, 1.0, 0.0),     # 21 threat_list_hit_ratio
    (0.0, 1.0, 0.0),     # 22 circadian_anomaly_score
    (0.0, 1.0, 0.0),     # 23 off_hours_ratio
    (0.0, 5.0, 1.0),     # 24 inter_arrival_cv
    (0.0, 1.0, 0.0),     # 25 beaconing_regularity
    (0.0, 30.0, 1.0),    # 26 burstiness_fano
    (0.0, 1.0, 0.0),     # 27 impossible_travel_score
    (0.0, 1.0, 0.0),     # 28 markov_transition_surprise
    (0.0, 1.0, 0.0),     # 29 kill_chain_depth
    (0.0, 1.0, 0.0),     # 30 priv_action_ratio
    (0.0, 1.0, 0.0),     # 31 exfil_action_ratio
    (0.0, 1.0, 0.0),     # 32 persistence_action_ratio
    (0.0, 1.0, 0.0),     # 33 evasion_destructive_ratio
    (0.0, 1.0, 0.0),     # 34 is_privileged_actor
    (0.0, 1.0, 0.0),     # 35 cross_actor_campaign_signal
)

NUM_FEATURES = len(BEHAVIORAL_FEATURE_NAMES)
NUM_CLASSES = len(BEHAVIORAL_PATTERN_CLASSES)
FEATURE_MIN = np.array([b[0] for b in FEATURE_BOUNDS], dtype=np.float32)
FEATURE_MAX = np.array([b[1] for b in FEATURE_BOUNDS], dtype=np.float32)
FEATURE_DEFAULT = np.array([b[2] for b in FEATURE_BOUNDS], dtype=np.float32)

CLASSIFIER_Z_CLIP = 10.0
AUTOENCODER_Z_CLIP = 10.0
LAYERNORM_EPS = 1e-5


# ---------------------------------------------------------------------------
# Synthetic Behavioral Telemetry Generator (Realistic Overlap & Sensor Noise)
# ---------------------------------------------------------------------------


def _trunc_norm(
    rng: np.random.Generator,
    n: int,
    mean: float,
    std: float,
    lo: float,
    hi: float,
) -> np.ndarray:
    vals = rng.normal(mean, std, size=n)
    return np.clip(vals, lo, hi).astype(np.float32)


def _beta_scaled(
    rng: np.random.Generator,
    n: int,
    a: float,
    b: float,
    lo: float = 0.0,
    hi: float = 1.0,
) -> np.ndarray:
    vals = rng.beta(a, b, size=n)
    return (lo + vals * (hi - lo)).astype(np.float32)


def _log_uniform(
    rng: np.random.Generator,
    n: int,
    lo: float,
    hi: float,
) -> np.ndarray:
    return np.exp(rng.uniform(math.log(lo), math.log(hi), size=n)).astype(np.float32)


def _finalize_window(
    rng: np.random.Generator,
    x: np.ndarray,
    event_count: np.ndarray,
    window_hours: np.ndarray,
    has_history_prob: float,
    privileged_probs: tuple[float, float, float],
    geo_dropout_prob: float = 0.08,
    noise_scale: float = 1.0,
) -> np.ndarray:
    """Enforce cross-feature physical coherence, cold-start masking, and sensor noise."""
    n = len(event_count)
    event_count = np.clip(event_count, 1.0, 1_000_000.0)
    window_hours = np.clip(window_hours, 0.01, 168.0)

    x[:, 0] = np.log1p(event_count)
    x[:, 1] = window_hours
    events_per_hour = event_count / np.maximum(window_hours, 0.01)
    x[:, 2] = np.log1p(events_per_hour)

    # Cold-start actors lack 90d baseline history; zero all history-dependent signals.
    has_hist = (rng.random(n) < has_history_prob).astype(np.float32)
    x[:, 6] = has_hist
    no_hist = has_hist < 0.5
    if np.any(no_hist):
        x[no_hist, 3] = 1.0
        x[no_hist, 4] = 0.0
        x[no_hist, 18] = 0.0
        x[no_hist, 19] = 0.0
        x[no_hist, 20] = 0.0
        x[no_hist, 22] = 0.0

    # Simulate partial GeoIP/ASN enrichment unavailability in real telemetry.
    if geo_dropout_prob > 0.0:
        no_geo = rng.random(n) < geo_dropout_prob
        if np.any(no_geo):
            x[no_geo, 15] = 0.0
            x[no_geo, 16] = 0.0
            x[no_geo, 18] = 0.0
            x[no_geo, 19] = 0.0
            x[no_geo, 27] = 0.0

    # Mutually exclusive outcomes: failure_ratio + denied_ratio <= 1.0.
    fail_sum = x[:, 7] + x[:, 8]
    over = fail_sum > 0.99
    if np.any(over):
        scale = 0.99 / fail_sum[over]
        x[over, 7] *= scale
        x[over, 8] *= scale

    x[:, 9] = np.minimum(x[:, 9], x[:, 0])

    # Distinct cardinality bounds.
    for col in (13, 14, 15, 16, 17):
        x[:, col] = np.minimum(x[:, col], x[:, 0])
    x[:, 15] = np.minimum(x[:, 15], x[:, 16] + 0.25)
    x[:, 16] = np.minimum(x[:, 16], x[:, 14] + 0.30)

    # Discrete actor privilege level: 0 (user/anon), 0.5 (api_key), 1.0 (admin).
    p0, p05, _ = privileged_probs
    r = rng.random(n)
    priv = np.zeros(n, dtype=np.float32)
    priv[r >= p0] = 0.5
    priv[r >= (p0 + p05)] = 1.0
    x[:, 34] = priv

    # Sensitive action ratios are mutually exclusive categories summing <= 1.0.
    act_sum = x[:, 30] + x[:, 31] + x[:, 32] + x[:, 33]
    over_act = act_sum > 0.98
    if np.any(over_act):
        scale = 0.98 / act_sum[over_act]
        for col in (30, 31, 32, 33):
            x[over_act, col] *= scale

    # Discretize kill_chain_depth to 0/6..6/6 steps.
    x[:, 29] = np.round(np.clip(x[:, 29], 0.0, 1.0) * 6.0) / 6.0

    # Inject realistic telemetry jitter across continuous dimensions.
    if noise_scale > 0.0:
        noise_stds = {
            3: 0.45,
            4: 0.85,
            5: 0.55,
            7: 0.045,
            8: 0.040,
            9: 0.25,
            10: 0.055,
            11: 0.075,
            12: 0.075,
            13: 0.30,
            14: 0.22,
            15: 0.14,
            16: 0.18,
            17: 0.18,
            18: 0.055,
            19: 0.060,
            20: 0.065,
            21: 0.030,
            22: 0.070,
            23: 0.070,
            24: 0.18,
            25: 0.070,
            26: 0.95,
            27: 0.060,
            28: 0.075,
            30: 0.045,
            31: 0.045,
            32: 0.045,
            33: 0.040,
            35: 0.055,
        }
        for col, std in noise_stds.items():
            if col in (3, 4, 18, 19, 20, 22):
                mask = ~no_hist
                if np.any(mask):
                    x[mask, col] += rng.normal(
                        0.0, std * noise_scale, size=int(np.sum(mask))
                    ).astype(np.float32)
            elif col == 21:
                # Only add threat-list noise when threat_list_hit_ratio > 0 or small false-hit rate.
                active = (x[:, 21] > 0.0) | (rng.random(n) < 0.02)
                if np.any(active):
                    x[active, col] += rng.normal(
                        0.0, std * noise_scale, size=int(np.sum(active))
                    ).astype(np.float32)
            else:
                x[:, col] += rng.normal(0.0, std * noise_scale, size=n).astype(np.float32)

    return np.clip(x, FEATURE_MIN, FEATURE_MAX).astype(np.float32)


def _sample_benign_ordinary(rng: np.random.Generator, n: int) -> np.ndarray:
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)
    events = _log_uniform(rng, n, 2.0, 220.0)
    hours = _log_uniform(rng, n, 0.2, 96.0)

    x[:, 3] = _trunc_norm(rng, n, 1.15, 0.70, 0.2, 4.5)
    x[:, 4] = _trunc_norm(rng, n, 0.25, 1.45, -3.0, 5.2)
    x[:, 5] = _trunc_norm(rng, n, 1.20, 0.85, 0.2, 5.0)
    x[:, 7] = _beta_scaled(rng, n, 0.8, 12.0, 0.0, 0.28)
    x[:, 8] = _beta_scaled(rng, n, 0.6, 18.0, 0.0, 0.18)
    x[:, 9] = np.log1p(
        rng.binomial(np.maximum(1, events.astype(int)), np.clip(x[:, 7] * 0.35, 0, 0.25))
    )
    x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.03, 0.78)
    x[:, 11] = _beta_scaled(rng, n, 2.5, 3.2, 0.04, 0.85)
    x[:, 12] = _beta_scaled(rng, n, 2.0, 3.2, 0.02, 0.82)
    x[:, 13] = np.log1p(np.maximum(1.0, events * _beta_scaled(rng, n, 1.6, 4.0, 0.04, 0.75)))
    x[:, 14] = np.log1p(rng.choice([1, 1, 1, 2, 2, 3, 4], size=n).astype(np.float32))
    x[:, 15] = np.log1p(rng.choice([1, 1, 1, 1, 2], size=n).astype(np.float32))
    x[:, 16] = np.log1p(rng.choice([1, 1, 1, 2, 3], size=n).astype(np.float32))
    x[:, 17] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
    x[:, 18] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.25)
    x[:, 19] = _beta_scaled(rng, n, 0.45, 12.0, 0.0, 0.35)
    x[:, 20] = _beta_scaled(rng, n, 0.7, 9.0, 0.0, 0.45)
    x[:, 21] = _beta_scaled(rng, n, 0.15, 40.0, 0.0, 0.06)
    x[:, 22] = _beta_scaled(rng, n, 1.3, 5.0, 0.0, 0.55)
    x[:, 23] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.58)
    x[:, 24] = _trunc_norm(rng, n, 1.35, 0.65, 0.25, 3.6)
    x[:, 25] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.48)
    x[:, 26] = _trunc_norm(rng, n, 2.2, 1.5, 0.3, 8.0)
    x[:, 27] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.22)
    x[:, 28] = _beta_scaled(rng, n, 1.6, 5.5, 0.0, 0.48)
    x[:, 29] = rng.choice([0.0, 0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.45, 0.25, 0.10, 0.15, 0.05]).astype(np.float32)
    x[:, 30] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.16)
    x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.20)
    x[:, 32] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.12)
    x[:, 33] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.08)
    x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.16)

    return _finalize_window(
        rng, x, events, hours, has_history_prob=0.80, privileged_probs=(0.76, 0.08, 0.16)
    )


def _sample_hard_negative(rng: np.random.Generator, archetype: str, n: int) -> np.ndarray:
    """Hard-negative benign archetypes with realistic 15% operational stress tails."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)
    stress = rng.random(n) < 0.15

    if archetype == "ci_release_bot":
        events = _log_uniform(rng, n, 18.0, 850.0)
        hours = _log_uniform(rng, n, 0.35, 24.0)
        x[:, 3] = _trunc_norm(rng, n, 1.4, 0.85, 0.3, 5.2)
        x[:, 4] = _trunc_norm(rng, n, 0.6, 1.6, -2.0, 5.8)
        x[:, 5] = _trunc_norm(rng, n, 1.9, 1.15, 0.4, 6.5)
        x[:, 7] = _beta_scaled(rng, n, 1.1, 11.0, 0.0, 0.24)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 20.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.3, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 1.6, 7.0, 0.02, 0.45)
        x[:, 11] = _beta_scaled(rng, n, 2.2, 4.2, 0.10, 0.68)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 4.8, 0.05, 0.60)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 32.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.14)
        x[:, 19] = _beta_scaled(rng, n, 0.35, 16.0, 0.0, 0.22)
        x[:, 20] = _beta_scaled(rng, n, 0.5, 12.0, 0.0, 0.30)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.4, 4.2, 0.0, 0.52)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.2, 0.10, 0.88)
        x[:, 24] = _trunc_norm(rng, n, 0.36, 0.25, 0.05, 1.3)
        x[:, 25] = _beta_scaled(rng, n, 3.0, 2.4, 0.18, 0.86)
        x[:, 26] = _trunc_norm(rng, n, 3.4, 2.0, 0.5, 10.5)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.12)
        x[:, 28] = _beta_scaled(rng, n, 1.6, 6.0, 0.0, 0.40)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.45, 0.25, 0.22, 0.08]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.6, 15.0, 0.0, 0.14)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.14)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 11.0, 0.0, 0.18)
        x[:, 33] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.06)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.14)
        # Stress tail: CI runner pool refresh (higher novel network + release burst).
        x[stress, 20] = np.maximum(x[stress, 20], rng.uniform(0.30, 0.65, size=int(np.sum(stress))))
        x[stress, 3] = np.maximum(x[stress, 3], rng.uniform(2.5, 5.5, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.90, privileged_probs=(0.05, 0.90, 0.05))

    if archetype == "traveling_executive":
        events = _log_uniform(rng, n, 4.0, 120.0)
        hours = _log_uniform(rng, n, 3.0, 72.0)
        x[:, 3] = _trunc_norm(rng, n, 1.2, 0.60, 0.3, 3.4)
        x[:, 4] = _trunc_norm(rng, n, 0.45, 1.3, -1.8, 4.2)
        x[:, 5] = _trunc_norm(rng, n, 1.2, 0.65, 0.3, 3.6)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 13.0, 0.0, 0.20)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 20.0, 0.0, 0.10)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 14.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.05, 0.68)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.4, 0.10, 0.76)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 3.6, 0.05, 0.72)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 38.0))
        x[:, 14] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([2, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 2.2, 2.5, 0.15, 0.92)
        x[:, 19] = _beta_scaled(rng, n, 2.4, 2.4, 0.15, 0.92)
        x[:, 20] = _beta_scaled(rng, n, 2.6, 2.0, 0.20, 0.95)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 2.5, 2.6, 0.15, 0.80)
        x[:, 23] = _beta_scaled(rng, n, 2.2, 2.5, 0.15, 0.82)
        x[:, 24] = _trunc_norm(rng, n, 1.45, 0.60, 0.45, 3.4)
        x[:, 25] = _beta_scaled(rng, n, 0.8, 5.5, 0.0, 0.30)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.3, 0.4, 6.8)
        x[:, 27] = _beta_scaled(rng, n, 1.4, 5.0, 0.0, 0.48)
        x[:, 28] = _beta_scaled(rng, n, 1.5, 5.8, 0.0, 0.40)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.45, 0.25, 0.22, 0.08]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.10)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.06)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.08)
        # Stress tail: airport VPN split-tunnel gives moderate travel score (0.35-0.55) without sensitive actions.
        x[stress, 27] = np.maximum(x[stress, 27], rng.uniform(0.32, 0.54, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.88, privileged_probs=(0.55, 0.0, 0.45), geo_dropout_prob=0.04)

    if archetype == "oncall_maintenance_admin":
        events = _log_uniform(rng, n, 8.0, 240.0)
        hours = _log_uniform(rng, n, 0.35, 12.0)
        x[:, 3] = _trunc_norm(rng, n, 2.3, 1.15, 0.7, 6.0)
        x[:, 4] = _trunc_norm(rng, n, 2.4, 1.55, -0.5, 6.8)
        x[:, 5] = _trunc_norm(rng, n, 2.0, 1.05, 0.5, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 1.1, 11.0, 0.0, 0.20)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 18.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 3.8, 0.08, 0.72)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 2.8, 0.20, 0.84)
        x[:, 12] = _beta_scaled(rng, n, 2.2, 3.5, 0.10, 0.75)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 36.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 19] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.12)
        x[:, 20] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 0.26)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 3.8, 1.5, 0.40, 1.00)
        x[:, 24] = _trunc_norm(rng, n, 1.25, 0.55, 0.35, 3.0)
        x[:, 25] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.35)
        x[:, 26] = _trunc_norm(rng, n, 2.8, 1.6, 0.5, 8.5)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.10)
        x[:, 28] = _beta_scaled(rng, n, 1.9, 5.2, 0.05, 0.44)
        x[:, 29] = rng.choice([0.0, 1.0 / 6.0, 1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.2, 4.8, 0.04, 0.40)
        x[:, 31] = _beta_scaled(rng, n, 0.6, 14.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 1.3, 7.5, 0.0, 0.24)
        x[:, 33] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.14)
        x[:, 35] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.10)
        # Stress tail: emergency break-glass maintenance (higher priv/config ratios from known VPN).
        x[stress, 30] = np.maximum(x[stress, 30], rng.uniform(0.25, 0.48, size=int(np.sum(stress))))
        x[stress, 33] = np.maximum(x[stress, 33], rng.uniform(0.08, 0.22, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.93, privileged_probs=(0.0, 0.05, 0.95))

    if archetype == "finance_monthend_exporter":
        events = _log_uniform(rng, n, 25.0, 520.0)
        hours = _log_uniform(rng, n, 0.8, 16.0)
        x[:, 3] = _trunc_norm(rng, n, 2.5, 1.15, 0.8, 6.2)
        x[:, 4] = _trunc_norm(rng, n, 2.6, 1.5, 0.0, 6.8)
        x[:, 5] = _trunc_norm(rng, n, 2.3, 1.05, 0.6, 5.5)
        x[:, 7] = _beta_scaled(rng, n, 0.7, 18.0, 0.0, 0.12)
        x[:, 8] = _beta_scaled(rng, n, 0.45, 24.0, 0.0, 0.08)
        x[:, 9] = _beta_scaled(rng, n, 0.25, 22.0, 0.0, 0.7)
        x[:, 10] = _beta_scaled(rng, n, 1.5, 6.5, 0.02, 0.38)
        x[:, 11] = _beta_scaled(rng, n, 2.0, 4.5, 0.08, 0.58)
        x[:, 12] = _beta_scaled(rng, n, 2.0, 4.8, 0.05, 0.56)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 28.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 26.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.2, 5.5, 0.0, 0.42)
        x[:, 23] = _beta_scaled(rng, n, 1.0, 6.0, 0.0, 0.42)
        x[:, 24] = _trunc_norm(rng, n, 1.15, 0.50, 0.35, 2.8)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.36)
        x[:, 26] = _trunc_norm(rng, n, 2.8, 1.5, 0.5, 8.0)
        x[:, 27] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 28] = _beta_scaled(rng, n, 1.4, 6.5, 0.0, 0.36)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.50, 0.25, 0.20, 0.05]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.06)
        x[:, 31] = _beta_scaled(rng, n, 3.2, 3.2, 0.16, 0.68)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.05)
        x[:, 33] = _beta_scaled(rng, n, 0.15, 32.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 26.0, 0.0, 0.08)
        # Stress tail: late-evening quarter-end close from office/home VPN.
        x[stress, 23] = np.maximum(x[stress, 23], rng.uniform(0.35, 0.72, size=int(np.sum(stress))))
        x[stress, 22] = np.maximum(x[stress, 22], rng.uniform(0.30, 0.62, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.92, privileged_probs=(0.86, 0.04, 0.10))

    if archetype == "noisy_webhook_retries":
        events = _log_uniform(rng, n, 15.0, 380.0)
        hours = _log_uniform(rng, n, 0.3, 12.0)
        x[:, 3] = _trunc_norm(rng, n, 2.2, 1.15, 0.6, 6.2)
        x[:, 4] = _trunc_norm(rng, n, 2.2, 1.6, -0.5, 6.8)
        x[:, 5] = _trunc_norm(rng, n, 2.0, 1.05, 0.5, 5.8)
        x[:, 7] = _beta_scaled(rng, n, 3.0, 2.8, 0.18, 0.72)
        x[:, 8] = _beta_scaled(rng, n, 0.5, 18.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 16.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 1.2, 8.0, 0.01, 0.28)
        x[:, 11] = _beta_scaled(rng, n, 1.5, 6.5, 0.02, 0.38)
        x[:, 12] = _beta_scaled(rng, n, 1.4, 6.5, 0.02, 0.38)
        x[:, 13] = np.log1p(rng.choice([1, 1, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 19] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 0.14)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.3, 5.0, 0.0, 0.42)
        x[:, 23] = _beta_scaled(rng, n, 1.8, 2.8, 0.05, 0.72)
        x[:, 24] = _trunc_norm(rng, n, 0.95, 0.48, 0.22, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.8, 3.8, 0.05, 0.58)
        x[:, 26] = _trunc_norm(rng, n, 4.8, 2.4, 1.0, 12.0)
        x[:, 27] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 28] = _beta_scaled(rng, n, 1.3, 6.5, 0.0, 0.34)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0], size=n).astype(np.float32)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.14)
        # Stress tail: rotated webhook secret briefly causes 401/403 retries from known provider IP.
        x[stress, 8] = np.maximum(x[stress, 8], rng.uniform(0.15, 0.40, size=int(np.sum(stress))))
        x[stress, 26] = np.maximum(x[stress, 26], rng.uniform(7.0, 13.0, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.88, privileged_probs=(0.12, 0.88, 0.0))

    if archetype == "healthcheck_poller":
        hours = _log_uniform(rng, n, 0.5, 48.0)
        rate = _log_uniform(rng, n, 6.0, 180.0)
        events = np.clip(hours * rate, 12.0, 6000.0)
        x[:, 3] = _trunc_norm(rng, n, 1.05, 0.25, 0.60, 2.2)
        x[:, 4] = _trunc_norm(rng, n, 0.1, 0.85, -1.8, 2.6)
        x[:, 5] = _trunc_norm(rng, n, 1.35, 0.70, 0.4, 3.8)
        x[:, 7] = _beta_scaled(rng, n, 0.5, 22.0, 0.0, 0.10)
        x[:, 8] = _beta_scaled(rng, n, 0.25, 30.0, 0.0, 0.05)
        x[:, 9] = np.zeros(n, dtype=np.float32)
        x[:, 10] = _beta_scaled(rng, n, 0.9, 14.0, 0.005, 0.16)
        x[:, 11] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.26)
        x[:, 12] = _beta_scaled(rng, n, 0.8, 10.0, 0.0, 0.28)
        x[:, 13] = np.log1p(rng.choice([1, 1, 2, 2, 3, 4, 6], size=n).astype(np.float32))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 19] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 20] = _beta_scaled(rng, n, 0.25, 24.0, 0.0, 0.10)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.0, 6.5, 0.0, 0.30)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.4, 0.20, 0.80)
        x[:, 24] = _trunc_norm(rng, n, 0.10, 0.08, 0.01, 0.32)
        x[:, 25] = _beta_scaled(rng, n, 5.5, 1.6, 0.52, 0.98)
        x[:, 26] = _trunc_norm(rng, n, 0.65, 0.55, 0.05, 2.8)
        x[:, 27] = np.zeros(n, dtype=np.float32)
        x[:, 28] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.22)
        x[:, 29] = np.zeros(n, dtype=np.float32)
        x[:, 35] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.08)
        # Stress tail: multi-endpoint healthcheck probe fleet rollout.
        x[stress, 13] = np.maximum(x[stress, 13], np.log1p(rng.uniform(5.0, 14.0, size=int(np.sum(stress)))))
        x[stress, 12] = np.maximum(x[stress, 12], rng.uniform(0.25, 0.48, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.92, privileged_probs=(0.18, 0.82, 0.0))

    if archetype == "power_engineer":
        events = _log_uniform(rng, n, 70.0, 1400.0)
        hours = _log_uniform(rng, n, 3.0, 96.0)
        x[:, 3] = _trunc_norm(rng, n, 1.25, 0.50, 0.45, 2.8)
        x[:, 4] = _trunc_norm(rng, n, 0.55, 1.15, -1.5, 3.5)
        x[:, 5] = _trunc_norm(rng, n, 3.0, 1.25, 1.1, 6.8)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 12.0, 0.0, 0.18)
        x[:, 8] = _beta_scaled(rng, n, 0.6, 16.0, 0.0, 0.12)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 4.2, 0.05, 0.62)
        x[:, 11] = _beta_scaled(rng, n, 4.2, 2.2, 0.30, 0.90)
        x[:, 12] = _beta_scaled(rng, n, 3.8, 2.4, 0.28, 0.88)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 15.0, 320.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.25, 28.0, 0.0, 0.08)
        x[:, 19] = _beta_scaled(rng, n, 0.35, 20.0, 0.0, 0.12)
        x[:, 20] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.18)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.4, 4.8, 0.0, 0.45)
        x[:, 23] = _beta_scaled(rng, n, 1.4, 4.5, 0.0, 0.48)
        x[:, 24] = _trunc_norm(rng, n, 1.35, 0.55, 0.40, 3.0)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.35)
        x[:, 26] = _trunc_norm(rng, n, 2.8, 1.4, 0.6, 7.5)
        x[:, 27] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.08)
        x[:, 28] = _beta_scaled(rng, n, 1.7, 5.5, 0.05, 0.38)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.40, 0.25, 0.25, 0.10]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.9, 12.0, 0.0, 0.18)
        x[:, 31] = _beta_scaled(rng, n, 0.9, 12.0, 0.0, 0.18)
        x[:, 32] = _beta_scaled(rng, n, 0.7, 15.0, 0.0, 0.12)
        x[:, 33] = _beta_scaled(rng, n, 0.35, 24.0, 0.0, 0.06)
        x[:, 35] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.10)
        # Stress tail: late sprint crunch across many repos/targets with occasional 403s.
        x[stress, 8] = np.maximum(x[stress, 8], rng.uniform(0.06, 0.16, size=int(np.sum(stress))))
        x[stress, 23] = np.maximum(x[stress, 23], rng.uniform(0.35, 0.65, size=int(np.sum(stress))))
        return _finalize_window(rng, x, events, hours, has_history_prob=0.93, privileged_probs=(0.55, 0.05, 0.40))

    if archetype == "multi_region_saas_user":
        events = _log_uniform(rng, n, 12.0, 320.0)
        hours = _log_uniform(rng, n, 3.0, 96.0)
        x[:, 3] = _trunc_norm(rng, n, 1.25, 0.55, 0.35, 3.2)
        x[:, 4] = _trunc_norm(rng, n, 0.35, 1.2, -1.8, 3.8)
        x[:, 5] = _trunc_norm(rng, n, 1.35, 0.70, 0.35, 3.8)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 14.0, 0.0, 0.16)
        x[:, 8] = _beta_scaled(rng, n, 0.55, 20.0, 0.0, 0.10)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.0)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 4.5, 0.04, 0.62)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.5, 0.10, 0.76)
        x[:, 12] = _beta_scaled(rng, n, 2.2, 3.6, 0.08, 0.76)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 60.0))
        x[:, 14] = np.log1p(rng.choice([3, 4, 5, 6, 8, 10], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4, 5, 6], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.0, 7.5, 0.0, 0.36)
        x[:, 19] = _beta_scaled(rng, n, 1.2, 6.0, 0.0, 0.42)
        x[:, 20] = _beta_scaled(rng, n, 1.5, 5.0, 0.0, 0.50)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 1.5, 4.8, 0.0, 0.48)
        x[:, 23] = _beta_scaled(rng, n, 1.6, 4.0, 0.0, 0.55)
        x[:, 24] = _trunc_norm(rng, n, 1.35, 0.58, 0.40, 3.2)
        x[:, 25] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.34)
        x[:, 26] = _trunc_norm(rng, n, 2.4, 1.3, 0.4, 7.0)
        x[:, 27] = _beta_scaled(rng, n, 1.2, 6.0, 0.0, 0.38)
        x[:, 28] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 0.34)
        x[:, 29] = rng.choice([0.0, 0.0, 1.0 / 6.0, 2.0 / 6.0], size=n, p=[0.48, 0.25, 0.20, 0.07]).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.10)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 16.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.08)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[:, 35] = _beta_scaled(rng, n, 0.3, 24.0, 0.0, 0.10)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.88, privileged_probs=(0.72, 0.18, 0.10))

    raise ValueError(f"Unknown hard-negative archetype: {archetype}")


def _sample_attack_class(rng: np.random.Generator, class_name: str, n: int) -> np.ndarray:
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)

    if class_name == "credential_stuffing_spray":
        events = _log_uniform(rng, n, 18.0, 5000.0)
        hours = _log_uniform(rng, n, 0.05, 12.0)
        x[:, 3] = _log_uniform(rng, n, 2.2, 48.0)
        x[:, 4] = _trunc_norm(rng, n, 10.5, 5.5, 2.2, 24.5)
        x[:, 5] = _log_uniform(rng, n, 2.5, 48.0)
        x[:, 7] = _beta_scaled(rng, n, 4.8, 2.0, 0.38, 0.99)
        x[:, 8] = _beta_scaled(rng, n, 1.3, 4.5, 0.0, 0.45)
        auth_fails = np.maximum(5.0, events * np.clip(x[:, 7] * rng.uniform(0.65, 1.0, size=n), 0.28, 0.99))
        x[:, 9] = np.log1p(auth_fails)
        x[:, 10] = _beta_scaled(rng, n, 1.2, 8.5, 0.005, 0.28)
        x[:, 11] = _beta_scaled(rng, n, 1.4, 5.5, 0.02, 0.44)
        x[:, 12] = _beta_scaled(rng, n, 3.0, 2.2, 0.25, 0.98)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 5.0, 900.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 140.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 1.0, 18.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 60.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 1.0, 24.0))
        x[:, 18] = _beta_scaled(rng, n, 2.0, 2.2, 0.10, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 2.8, 1.8, 0.20, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.5, 1.5, 0.35, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.5, 2.8, 0.0, 0.95) * (rng.random(n) > 0.22)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.4, 0.10, 0.95)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.4, 0.08, 0.95)
        x[:, 24] = _trunc_norm(rng, n, 0.50, 0.42, 0.03, 1.8)
        x[:, 25] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.88)
        x[:, 26] = _trunc_norm(rng, n, 10.0, 5.8, 2.0, 27.0)
        x[:, 27] = _beta_scaled(rng, n, 1.0, 4.5, 0.0, 0.55)
        x[:, 28] = _beta_scaled(rng, n, 2.2, 3.0, 0.12, 0.75)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 31] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.06)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.06)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 32.0, 0.0, 0.05)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.0, 0.15, 1.0)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.55, privileged_probs=(0.88, 0.08, 0.04))

    if class_name == "impossible_travel_hijack":
        events = _log_uniform(rng, n, 5.0, 260.0)
        hours = _log_uniform(rng, n, 0.08, 12.0)
        x[:, 3] = _log_uniform(rng, n, 1.2, 16.0)
        x[:, 4] = _trunc_norm(rng, n, 4.8, 3.5, 0.5, 16.5)
        x[:, 5] = _log_uniform(rng, n, 1.1, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 1.3, 6.5, 0.0, 0.42)
        x[:, 8] = _beta_scaled(rng, n, 0.9, 9.0, 0.0, 0.28)
        x[:, 9] = np.log1p(rng.uniform(0.0, 8.0, size=n)) * (rng.random(n) < 0.50)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.08, 0.76)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 2.8, 0.18, 0.86)
        x[:, 12] = _beta_scaled(rng, n, 2.6, 3.0, 0.14, 0.85)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 80.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 2.0, 16.0))
        x[:, 15] = np.log1p(rng.choice([2, 2, 3, 3, 4, 5, 6], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4, 5, 6, 8], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 3.6, 2.0, 0.30, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.2, 1.6, 0.40, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.2, 3.4, 0.0, 0.85) * (rng.random(n) > 0.35)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 2.6, 2.2, 0.15, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 1.1, 0.58, 0.20, 2.9)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.38)
        x[:, 26] = _trunc_norm(rng, n, 3.8, 2.4, 0.7, 13.0)
        x[:, 27] = _beta_scaled(rng, n, 4.8, 1.8, 0.46, 1.0)
        x[:, 28] = _beta_scaled(rng, n, 3.2, 2.4, 0.24, 0.92)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.0, 7.0, 0.0, 0.28)
        x[:, 31] = _beta_scaled(rng, n, 1.2, 6.0, 0.0, 0.34)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 8.0, 0.0, 0.24)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 1.1, 4.5, 0.0, 0.55)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.82, privileged_probs=(0.64, 0.08, 0.28), geo_dropout_prob=0.0)

    if class_name == "privilege_escalation_chain":
        events = _log_uniform(rng, n, 8.0, 280.0)
        hours = _log_uniform(rng, n, 0.08, 16.0)
        x[:, 3] = _log_uniform(rng, n, 1.6, 22.0)
        x[:, 4] = _trunc_norm(rng, n, 6.8, 4.0, 1.5, 20.5)
        x[:, 5] = _log_uniform(rng, n, 1.6, 20.0)
        x[:, 7] = _beta_scaled(rng, n, 1.2, 7.0, 0.0, 0.35)
        x[:, 8] = _beta_scaled(rng, n, 2.3, 4.5, 0.04, 0.60)
        x[:, 9] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 1.8)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.0, 0.10, 0.82)
        x[:, 11] = _beta_scaled(rng, n, 4.0, 2.2, 0.30, 0.94)
        x[:, 12] = _beta_scaled(rng, n, 2.8, 3.0, 0.16, 0.84)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 65.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.3, 4.0, 0.0, 0.80)
        x[:, 19] = _beta_scaled(rng, n, 1.9, 3.0, 0.05, 0.92)
        x[:, 20] = _beta_scaled(rng, n, 2.4, 2.4, 0.08, 0.96)
        x[:, 21] = _beta_scaled(rng, n, 0.6, 8.0, 0.0, 0.45) * (rng.random(n) > 0.35)
        x[:, 22] = _beta_scaled(rng, n, 2.8, 2.4, 0.15, 0.96)
        x[:, 23] = _beta_scaled(rng, n, 2.5, 2.4, 0.12, 0.96)
        x[:, 24] = _trunc_norm(rng, n, 0.95, 0.50, 0.18, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.1, 4.8, 0.0, 0.42)
        x[:, 26] = _trunc_norm(rng, n, 4.8, 2.8, 0.9, 15.0)
        x[:, 27] = _beta_scaled(rng, n, 0.8, 6.0, 0.0, 0.40)
        x[:, 28] = _beta_scaled(rng, n, 4.4, 2.0, 0.38, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 4.0, 2.8, 0.24, 0.86)
        x[:, 31] = _beta_scaled(rng, n, 0.7, 9.5, 0.0, 0.22)
        x[:, 32] = _beta_scaled(rng, n, 1.4, 5.8, 0.0, 0.32)
        x[:, 33] = _beta_scaled(rng, n, 0.8, 8.5, 0.0, 0.22)
        x[:, 35] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.50)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.80, privileged_probs=(0.56, 0.20, 0.24))

    if class_name == "data_exfiltration_staging":
        events = _log_uniform(rng, n, 35.0, 4500.0)
        hours = _log_uniform(rng, n, 0.15, 24.0)
        x[:, 3] = _log_uniform(rng, n, 3.0, 38.0)
        x[:, 4] = _trunc_norm(rng, n, 9.5, 5.0, 2.8, 23.5)
        x[:, 5] = _log_uniform(rng, n, 3.0, 36.0)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 11.0, 0.0, 0.22)
        x[:, 8] = _beta_scaled(rng, n, 1.3, 7.5, 0.0, 0.32)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 1.6, 6.0, 0.02, 0.42)
        x[:, 11] = _beta_scaled(rng, n, 2.3, 4.0, 0.10, 0.68)
        x[:, 12] = _beta_scaled(rng, n, 4.5, 2.0, 0.40, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 16.0, 1600.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.4, 3.8, 0.0, 0.88)
        x[:, 19] = _beta_scaled(rng, n, 1.8, 3.0, 0.04, 0.95)
        x[:, 20] = _beta_scaled(rng, n, 2.4, 2.4, 0.08, 0.98)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.0, 0.0, 0.50) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.4, 2.0, 0.25, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.4, 1.8, 0.28, 1.00)
        x[:, 24] = _trunc_norm(rng, n, 0.75, 0.48, 0.10, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.6, 3.5, 0.04, 0.68)
        x[:, 26] = _trunc_norm(rng, n, 8.5, 5.0, 1.8, 25.0)
        x[:, 27] = _beta_scaled(rng, n, 0.7, 6.0, 0.0, 0.42)
        x[:, 28] = _beta_scaled(rng, n, 3.4, 2.4, 0.25, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.16)
        x[:, 31] = _beta_scaled(rng, n, 4.4, 2.4, 0.26, 0.94)
        x[:, 32] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.12)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 1.0, 4.5, 0.0, 0.58)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.82, privileged_probs=(0.55, 0.25, 0.20))

    if class_name == "lateral_token_abuse":
        events = _log_uniform(rng, n, 18.0, 1600.0)
        hours = _log_uniform(rng, n, 0.15, 24.0)
        x[:, 3] = _log_uniform(rng, n, 2.0, 28.0)
        x[:, 4] = _trunc_norm(rng, n, 7.0, 4.2, 1.5, 20.5)
        x[:, 5] = _log_uniform(rng, n, 2.0, 25.0)
        x[:, 7] = _beta_scaled(rng, n, 1.4, 6.0, 0.0, 0.38)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 4.5, 0.05, 0.55)
        x[:, 9] = _beta_scaled(rng, n, 0.8, 8.0, 0.0, 2.2)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 4.2, 0.04, 0.65)
        x[:, 11] = _beta_scaled(rng, n, 3.0, 3.0, 0.18, 0.84)
        x[:, 12] = _beta_scaled(rng, n, 4.2, 2.2, 0.35, 0.96)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 8.0, 480.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 4.0, 160.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 2.0, 24.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 3.0, 75.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 2.0, 25.0))
        x[:, 18] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.4, 1.5, 0.42, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.8, 1.4, 0.45, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.4, 3.2, 0.0, 0.80) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.4, 2.4, 0.12, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 2.4, 2.4, 0.12, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.85, 0.50, 0.10, 2.5)
        x[:, 25] = _beta_scaled(rng, n, 1.4, 4.0, 0.0, 0.58)
        x[:, 26] = _trunc_norm(rng, n, 6.0, 3.8, 1.0, 19.0)
        x[:, 27] = _beta_scaled(rng, n, 2.6, 2.8, 0.18, 0.88)
        x[:, 28] = _beta_scaled(rng, n, 3.4, 2.4, 0.25, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.8, 9.0, 0.0, 0.22)
        x[:, 31] = _beta_scaled(rng, n, 1.2, 6.5, 0.0, 0.30)
        x[:, 32] = _beta_scaled(rng, n, 0.8, 9.0, 0.0, 0.22)
        x[:, 33] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 0.12)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.98)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.80, privileged_probs=(0.12, 0.76, 0.12))

    if class_name == "persistence_backdoor_install":
        events = _log_uniform(rng, n, 4.0, 120.0)
        hours = _log_uniform(rng, n, 0.08, 24.0)
        x[:, 3] = _log_uniform(rng, n, 1.3, 16.0)
        x[:, 4] = _trunc_norm(rng, n, 5.0, 3.2, 1.0, 17.0)
        x[:, 5] = _log_uniform(rng, n, 1.2, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.25)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.28)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.2, 0.10, 0.84)
        x[:, 11] = _beta_scaled(rng, n, 3.2, 2.8, 0.20, 0.88)
        x[:, 12] = _beta_scaled(rng, n, 2.4, 3.4, 0.10, 0.78)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 2.0, 35.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.5, 3.6, 0.0, 0.88)
        x[:, 19] = _beta_scaled(rng, n, 2.0, 2.8, 0.05, 0.95)
        x[:, 20] = _beta_scaled(rng, n, 2.5, 2.2, 0.12, 0.98)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.0, 0.0, 0.45) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.0, 0.22, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.0, 0.18, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 1.0, 0.52, 0.18, 2.6)
        x[:, 25] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.38)
        x[:, 26] = _trunc_norm(rng, n, 3.4, 2.1, 0.6, 11.5)
        x[:, 27] = _beta_scaled(rng, n, 0.7, 6.5, 0.0, 0.38)
        x[:, 28] = _beta_scaled(rng, n, 4.4, 2.0, 0.36, 0.98)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.4, 5.5, 0.0, 0.34)
        x[:, 31] = _beta_scaled(rng, n, 0.5, 14.0, 0.0, 0.16)
        x[:, 32] = _beta_scaled(rng, n, 4.2, 2.5, 0.24, 0.90)
        x[:, 33] = _beta_scaled(rng, n, 0.7, 10.0, 0.0, 0.22)
        x[:, 35] = _beta_scaled(rng, n, 0.9, 5.0, 0.0, 0.50)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.82, privileged_probs=(0.35, 0.28, 0.37))

    if class_name == "defense_evasion_tamper":
        events = _log_uniform(rng, n, 6.0, 280.0)
        hours = _log_uniform(rng, n, 0.05, 12.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 22.0)
        x[:, 4] = _trunc_norm(rng, n, 7.0, 4.2, 1.5, 21.0)
        x[:, 5] = _log_uniform(rng, n, 1.8, 20.0)
        x[:, 7] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.28)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.30)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.08, 0.80)
        x[:, 11] = _beta_scaled(rng, n, 3.2, 2.8, 0.18, 0.88)
        x[:, 12] = _beta_scaled(rng, n, 2.5, 3.2, 0.12, 0.82)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 95.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.3, 4.0, 0.0, 0.82)
        x[:, 19] = _beta_scaled(rng, n, 1.8, 3.0, 0.04, 0.92)
        x[:, 20] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.95)
        x[:, 21] = _beta_scaled(rng, n, 0.7, 7.5, 0.0, 0.48) * (rng.random(n) > 0.40)
        x[:, 22] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.2, 0.16, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.85, 0.48, 0.12, 2.4)
        x[:, 25] = _beta_scaled(rng, n, 1.1, 4.8, 0.0, 0.45)
        x[:, 26] = _trunc_norm(rng, n, 5.5, 3.4, 1.0, 18.5)
        x[:, 27] = _beta_scaled(rng, n, 0.6, 7.0, 0.0, 0.38)
        x[:, 28] = _beta_scaled(rng, n, 4.6, 1.8, 0.40, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.4, 5.8, 0.0, 0.34)
        x[:, 31] = _beta_scaled(rng, n, 0.6, 12.0, 0.0, 0.18)
        x[:, 32] = _beta_scaled(rng, n, 0.9, 9.0, 0.0, 0.24)
        x[:, 33] = _beta_scaled(rng, n, 4.2, 2.4, 0.24, 0.94)
        x[:, 35] = _beta_scaled(rng, n, 1.0, 5.0, 0.0, 0.55)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.82, privileged_probs=(0.18, 0.27, 0.55))

    if class_name == "automated_scraping_beaconing":
        events = _log_uniform(rng, n, 50.0, 9000.0)
        hours = _log_uniform(rng, n, 0.25, 48.0)
        x[:, 3] = _log_uniform(rng, n, 2.6, 42.0)
        x[:, 4] = _trunc_norm(rng, n, 9.5, 5.2, 2.5, 24.0)
        x[:, 5] = _log_uniform(rng, n, 2.6, 40.0)
        x[:, 7] = _beta_scaled(rng, n, 1.5, 6.5, 0.0, 0.45)
        x[:, 8] = _beta_scaled(rng, n, 1.6, 5.5, 0.02, 0.50)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 15.0, 0.0, 1.5)
        x[:, 10] = _beta_scaled(rng, n, 1.1, 10.0, 0.005, 0.22)
        x[:, 11] = _beta_scaled(rng, n, 1.4, 6.0, 0.02, 0.40)
        x[:, 12] = _beta_scaled(rng, n, 4.8, 1.8, 0.44, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 18.0, 3500.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 24.0))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 14.0))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.7, 3.0, 0.0, 0.90)
        x[:, 19] = _beta_scaled(rng, n, 2.6, 2.0, 0.16, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.0, 1.8, 0.20, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.4, 3.0, 0.0, 0.88) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 2.4, 2.2, 0.12, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.15, 0.12, 0.01, 0.48)
        x[:, 25] = _beta_scaled(rng, n, 4.8, 1.8, 0.48, 0.99)
        x[:, 26] = _trunc_norm(rng, n, 2.5, 1.9, 0.2, 9.5)
        x[:, 27] = _beta_scaled(rng, n, 0.4, 12.0, 0.0, 0.24)
        x[:, 28] = _beta_scaled(rng, n, 2.3, 3.2, 0.10, 0.74)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.2, 28.0, 0.0, 0.05)
        x[:, 31] = _beta_scaled(rng, n, 0.9, 10.0, 0.0, 0.22)
        x[:, 32] = _beta_scaled(rng, n, 0.2, 30.0, 0.0, 0.05)
        x[:, 33] = _beta_scaled(rng, n, 0.2, 32.0, 0.0, 0.04)
        x[:, 35] = _beta_scaled(rng, n, 1.8, 3.0, 0.05, 0.85)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.68, privileged_probs=(0.54, 0.42, 0.04))

    if class_name == "supply_chain_deploy_abuse":
        events = _log_uniform(rng, n, 10.0, 360.0)
        hours = _log_uniform(rng, n, 0.12, 16.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 18.0)
        x[:, 4] = _trunc_norm(rng, n, 6.0, 3.6, 1.4, 18.5)
        x[:, 5] = _log_uniform(rng, n, 1.8, 18.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 9.0, 0.0, 0.28)
        x[:, 8] = _beta_scaled(rng, n, 1.0, 9.5, 0.0, 0.28)
        x[:, 9] = _beta_scaled(rng, n, 0.35, 18.0, 0.0, 1.1)
        x[:, 10] = _beta_scaled(rng, n, 2.8, 3.0, 0.10, 0.80)
        x[:, 11] = _beta_scaled(rng, n, 4.4, 2.0, 0.38, 0.95)
        x[:, 12] = _beta_scaled(rng, n, 3.2, 2.8, 0.18, 0.86)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 4.0, 70.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 2, 3, 4, 5], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 2, 3, 4], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 2.3, 2.4, 0.12, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 3.8, 1.7, 0.34, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 4.4, 1.5, 0.40, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 0.9, 6.0, 0.0, 0.55) * (rng.random(n) > 0.38)
        x[:, 22] = _beta_scaled(rng, n, 3.6, 1.8, 0.30, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.2, 2.0, 0.25, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.60, 0.38, 0.08, 1.9)
        x[:, 25] = _beta_scaled(rng, n, 2.0, 3.0, 0.08, 0.74)
        x[:, 26] = _trunc_norm(rng, n, 5.2, 3.0, 1.0, 16.0)
        x[:, 27] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.54)
        x[:, 28] = _beta_scaled(rng, n, 4.8, 1.8, 0.44, 0.99)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.2, 5.8, 0.05, 0.36)
        x[:, 31] = _beta_scaled(rng, n, 1.0, 8.0, 0.0, 0.24)
        x[:, 32] = _beta_scaled(rng, n, 2.4, 5.4, 0.06, 0.40)
        x[:, 33] = _beta_scaled(rng, n, 1.8, 6.2, 0.04, 0.34)
        x[:, 35] = _beta_scaled(rng, n, 2.0, 3.0, 0.08, 0.82)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.86, privileged_probs=(0.06, 0.64, 0.30))

    if class_name == "webhook_replay_flood":
        events = _log_uniform(rng, n, 100.0, 25000.0)
        hours = _log_uniform(rng, n, 0.04, 6.0)
        x[:, 3] = _log_uniform(rng, n, 5.0, 50.0)
        x[:, 4] = _trunc_norm(rng, n, 13.5, 5.8, 4.8, 25.0)
        x[:, 5] = _log_uniform(rng, n, 5.0, 50.0)
        x[:, 7] = _beta_scaled(rng, n, 4.0, 2.4, 0.28, 0.92)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 3.5, 0.08, 0.72)
        x[:, 9] = _beta_scaled(rng, n, 0.5, 12.0, 0.0, 1.8)
        x[:, 10] = _beta_scaled(rng, n, 0.8, 14.0, 0.002, 0.14)
        x[:, 11] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.25)
        x[:, 12] = _beta_scaled(rng, n, 1.1, 8.0, 0.0, 0.32)
        x[:, 13] = np.log1p(rng.choice([1, 1, 2, 3, 4, 6, 8], size=n).astype(np.float32))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 1.0, 35.0))
        x[:, 15] = np.log1p(rng.choice([1, 1, 2, 3, 5], size=n).astype(np.float32))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 1.0, 18.0))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 1.8, 2.8, 0.04, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 2.8, 2.0, 0.18, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 3.4, 1.8, 0.25, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 1.3, 3.2, 0.0, 0.82) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 2.2, 2.5, 0.08, 0.95)
        x[:, 23] = _beta_scaled(rng, n, 2.0, 2.5, 0.08, 0.95)
        x[:, 24] = _trunc_norm(rng, n, 0.26, 0.22, 0.01, 0.90)
        x[:, 25] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.96)
        x[:, 26] = _trunc_norm(rng, n, 17.0, 6.2, 6.5, 30.0)
        x[:, 27] = _beta_scaled(rng, n, 0.5, 9.0, 0.0, 0.28)
        x[:, 28] = _beta_scaled(rng, n, 2.6, 3.0, 0.16, 0.82)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0], size=n).astype(np.float32)
        x[:, 33] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.08)
        x[:, 35] = _beta_scaled(rng, n, 2.6, 2.4, 0.12, 0.95)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.75, privileged_probs=(0.35, 0.65, 0.0))

    if class_name == "insider_slow_burn_drift":
        events = _log_uniform(rng, n, 35.0, 1100.0)
        hours = _log_uniform(rng, n, 36.0, 168.0)
        x[:, 3] = _trunc_norm(rng, n, 2.1, 0.80, 1.0, 4.5)
        x[:, 4] = _trunc_norm(rng, n, 3.2, 1.5, 1.0, 7.5)
        x[:, 5] = _trunc_norm(rng, n, 2.4, 1.1, 0.9, 6.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.24)
        x[:, 8] = _beta_scaled(rng, n, 2.6, 5.5, 0.06, 0.48)
        x[:, 9] = _beta_scaled(rng, n, 0.4, 16.0, 0.0, 1.4)
        x[:, 10] = _beta_scaled(rng, n, 2.2, 4.5, 0.04, 0.56)
        x[:, 11] = _beta_scaled(rng, n, 3.4, 2.6, 0.26, 0.86)
        x[:, 12] = _beta_scaled(rng, n, 5.0, 1.8, 0.48, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 20.0, 850.0))
        x[:, 14] = np.log1p(rng.choice([1, 1, 2, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.3, 22.0, 0.0, 0.14)
        x[:, 19] = _beta_scaled(rng, n, 0.4, 18.0, 0.0, 0.18)
        x[:, 20] = _beta_scaled(rng, n, 0.6, 11.0, 0.0, 0.28)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 3.6, 2.0, 0.28, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 3.6, 2.0, 0.30, 0.94)
        x[:, 24] = _trunc_norm(rng, n, 1.50, 0.58, 0.55, 3.4)
        x[:, 25] = _beta_scaled(rng, n, 0.85, 5.8, 0.0, 0.32)
        x[:, 26] = _trunc_norm(rng, n, 2.2, 1.2, 0.5, 5.8)
        x[:, 27] = _beta_scaled(rng, n, 0.25, 25.0, 0.0, 0.10)
        x[:, 28] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.88)
        x[:, 29] = rng.choice([1.0 / 6.0, 2.0 / 6.0, 3.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 0.65, 11.0, 0.0, 0.18)
        x[:, 31] = _beta_scaled(rng, n, 2.6, 4.8, 0.10, 0.48)
        x[:, 32] = _beta_scaled(rng, n, 0.55, 13.0, 0.0, 0.14)
        x[:, 33] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.08)
        x[:, 35] = _beta_scaled(rng, n, 0.35, 22.0, 0.0, 0.12)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.94, privileged_probs=(0.66, 0.04, 0.30))

    raise ValueError(f"Unknown attack class: {class_name}")


def _sample_ood_zero_day(rng: np.random.Generator, family: str, n: int) -> np.ndarray:
    """Unseen zero-day attack families NEVER used during training of Head A or Head B."""
    x = np.zeros((n, NUM_FEATURES), dtype=np.float32)

    if family == "ood_ai_agent_tool_loop_runaway":
        events = _log_uniform(rng, n, 120.0, 6000.0)
        hours = _log_uniform(rng, n, 0.08, 4.0)
        x[:, 3] = _log_uniform(rng, n, 5.0, 38.0)
        x[:, 4] = _trunc_norm(rng, n, 12.5, 4.5, 4.0, 24.0)
        x[:, 5] = _log_uniform(rng, n, 5.0, 38.0)
        x[:, 7] = _beta_scaled(rng, n, 2.2, 3.8, 0.10, 0.60)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 3.8, 0.10, 0.60)
        x[:, 10] = _beta_scaled(rng, n, 5.5, 1.6, 0.55, 0.98)
        x[:, 11] = _beta_scaled(rng, n, 6.5, 1.3, 0.72, 0.99)
        x[:, 12] = _beta_scaled(rng, n, 6.0, 1.6, 0.62, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 30.0, 1800.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.5, 10.0, 0.0, 0.25)
        x[:, 19] = _beta_scaled(rng, n, 1.5, 3.5, 0.0, 0.70)
        x[:, 20] = _beta_scaled(rng, n, 2.0, 2.5, 0.10, 0.85)
        x[:, 21] = _beta_scaled(rng, n, 0.3, 14.0, 0.0, 0.15)
        x[:, 22] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.92)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.2, 0.20, 0.92)
        x[:, 24] = _trunc_norm(rng, n, 0.14, 0.09, 0.01, 0.35)
        x[:, 25] = _beta_scaled(rng, n, 5.5, 1.6, 0.55, 0.98)
        x[:, 26] = _trunc_norm(rng, n, 17.5, 5.5, 6.5, 29.0)
        x[:, 28] = _beta_scaled(rng, n, 5.5, 1.5, 0.58, 0.99)
        x[:, 29] = rng.choice([3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.5, 4.5, 0.12, 0.38)
        x[:, 31] = _beta_scaled(rng, n, 2.5, 4.5, 0.12, 0.38)
        x[:, 32] = _beta_scaled(rng, n, 1.5, 6.5, 0.04, 0.18)
        x[:, 33] = _beta_scaled(rng, n, 2.0, 5.5, 0.08, 0.28)
        x[:, 35] = _beta_scaled(rng, n, 2.2, 2.8, 0.12, 0.80)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.85, privileged_probs=(0.0, 0.70, 0.30))

    if family == "ood_cryptomining_control_plane_hijack":
        events = _log_uniform(rng, n, 25.0, 800.0)
        hours = _log_uniform(rng, n, 0.2, 12.0)
        x[:, 3] = _log_uniform(rng, n, 3.5, 32.0)
        x[:, 4] = _trunc_norm(rng, n, 10.5, 4.5, 3.5, 22.0)
        x[:, 5] = _log_uniform(rng, n, 3.5, 32.0)
        x[:, 7] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.38)
        x[:, 8] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.38)
        x[:, 10] = _beta_scaled(rng, n, 2.5, 3.5, 0.10, 0.68)
        x[:, 11] = _beta_scaled(rng, n, 3.5, 2.5, 0.28, 0.85)
        x[:, 12] = _beta_scaled(rng, n, 3.5, 2.5, 0.28, 0.85)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 12.0, 350.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 6.0, 100.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 3.0, 18.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 5.0, 60.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 2.0, 18.0))
        x[:, 18] = _beta_scaled(rng, n, 4.5, 1.6, 0.45, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.5, 1.6, 0.45, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.0, 1.4, 0.50, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 3.8, 2.0, 0.28, 0.95)
        x[:, 22] = _beta_scaled(rng, n, 3.8, 1.8, 0.35, 0.98)
        x[:, 23] = _beta_scaled(rng, n, 3.5, 1.8, 0.35, 0.98)
        x[:, 24] = _trunc_norm(rng, n, 0.32, 0.22, 0.04, 1.1)
        x[:, 25] = _beta_scaled(rng, n, 3.5, 2.2, 0.30, 0.90)
        x[:, 26] = _trunc_norm(rng, n, 12.0, 5.0, 3.5, 25.0)
        x[:, 27] = _beta_scaled(rng, n, 3.8, 2.0, 0.35, 0.92)
        x[:, 28] = _beta_scaled(rng, n, 4.8, 1.8, 0.45, 0.98)
        x[:, 29] = rng.choice([3.0 / 6.0, 4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.25)
        x[:, 32] = _beta_scaled(rng, n, 3.8, 2.8, 0.22, 0.52)
        x[:, 33] = _beta_scaled(rng, n, 3.5, 3.0, 0.20, 0.48)
        x[:, 35] = _beta_scaled(rng, n, 4.8, 1.6, 0.48, 1.0)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.75, privileged_probs=(0.10, 0.50, 0.40))

    if family == "ood_session_fixation_shadow_admin":
        events = _log_uniform(rng, n, 4.0, 30.0)
        hours = _log_uniform(rng, n, 0.02, 0.6)
        x[:, 3] = _log_uniform(rng, n, 3.5, 24.0)
        x[:, 4] = _trunc_norm(rng, n, 8.5, 4.0, 2.5, 19.0)
        x[:, 5] = _log_uniform(rng, n, 3.5, 22.0)
        x[:, 7] = _beta_scaled(rng, n, 0.8, 10.0, 0.0, 0.20)
        x[:, 8] = _beta_scaled(rng, n, 2.2, 4.5, 0.08, 0.50)
        x[:, 10] = _beta_scaled(rng, n, 4.8, 1.8, 0.45, 0.95)
        x[:, 11] = _beta_scaled(rng, n, 5.2, 1.6, 0.55, 0.98)
        x[:, 12] = _beta_scaled(rng, n, 4.0, 2.2, 0.35, 0.92)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 3.0, 24.0))
        x[:, 14] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 15] = np.log1p(rng.choice([2, 3], size=n).astype(np.float32))
        x[:, 16] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([2, 3, 4], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.2, 1.5, 0.55, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 2.2, 2.8, 0.10, 0.85) * (rng.random(n) > 0.30)
        x[:, 22] = _beta_scaled(rng, n, 4.8, 1.6, 0.50, 1.0)
        x[:, 23] = _beta_scaled(rng, n, 4.5, 1.6, 0.48, 1.0)
        x[:, 24] = _trunc_norm(rng, n, 0.60, 0.35, 0.10, 1.6)
        x[:, 25] = _beta_scaled(rng, n, 1.2, 4.5, 0.0, 0.40)
        x[:, 26] = _trunc_norm(rng, n, 6.8, 3.2, 1.5, 16.0)
        x[:, 27] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.98)
        x[:, 28] = _beta_scaled(rng, n, 5.8, 1.5, 0.62, 1.0)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 3.8, 2.8, 0.25, 0.52)
        x[:, 32] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.20)
        x[:, 33] = _beta_scaled(rng, n, 3.8, 2.8, 0.25, 0.52)
        x[:, 35] = _beta_scaled(rng, n, 2.4, 2.8, 0.15, 0.85)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.90, privileged_probs=(0.90, 0.05, 0.05))

    if family == "ood_distributed_low_rate_recon_swarm":
        events = _log_uniform(rng, n, 60.0, 900.0)
        hours = _log_uniform(rng, n, 12.0, 96.0)
        x[:, 3] = _log_uniform(rng, n, 1.8, 12.0)
        x[:, 4] = _trunc_norm(rng, n, 5.2, 3.0, 1.0, 14.0)
        x[:, 5] = _log_uniform(rng, n, 2.0, 14.0)
        x[:, 7] = _beta_scaled(rng, n, 2.5, 4.5, 0.10, 0.48)
        x[:, 8] = _beta_scaled(rng, n, 4.0, 2.6, 0.30, 0.80)
        x[:, 10] = _beta_scaled(rng, n, 2.0, 5.0, 0.05, 0.45)
        x[:, 11] = _beta_scaled(rng, n, 2.5, 3.5, 0.15, 0.68)
        x[:, 12] = _beta_scaled(rng, n, 6.0, 1.5, 0.65, 0.99)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 40.0, 800.0))
        x[:, 14] = np.log1p(_log_uniform(rng, n, 25.0, 300.0))
        x[:, 15] = np.log1p(_log_uniform(rng, n, 8.0, 45.0))
        x[:, 16] = np.log1p(_log_uniform(rng, n, 15.0, 160.0))
        x[:, 17] = np.log1p(_log_uniform(rng, n, 12.0, 100.0))
        x[:, 18] = _beta_scaled(rng, n, 5.0, 1.5, 0.55, 1.0)
        x[:, 19] = _beta_scaled(rng, n, 5.0, 1.5, 0.55, 1.0)
        x[:, 20] = _beta_scaled(rng, n, 5.5, 1.4, 0.60, 1.0)
        x[:, 21] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.92) * (rng.random(n) > 0.25)
        x[:, 22] = _beta_scaled(rng, n, 2.8, 2.4, 0.20, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 2.8, 2.4, 0.20, 0.90)
        x[:, 24] = _trunc_norm(rng, n, 0.18, 0.12, 0.02, 0.45)
        x[:, 25] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.95)
        x[:, 26] = _trunc_norm(rng, n, 9.5, 4.0, 2.5, 20.0)
        x[:, 27] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.90)
        x[:, 28] = _beta_scaled(rng, n, 3.8, 2.2, 0.30, 0.90)
        x[:, 29] = rng.choice([2.0 / 6.0, 3.0 / 6.0, 4.0 / 6.0], size=n).astype(np.float32)
        x[:, 31] = _beta_scaled(rng, n, 1.5, 6.0, 0.05, 0.25)
        x[:, 35] = _beta_scaled(rng, n, 5.5, 1.5, 0.60, 1.0)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.70, privileged_probs=(0.75, 0.25, 0.0))

    if family == "ood_stealth_token_minting_drift":
        # Deliberately subtle zero-day: low velocity, known country, zero threat-list hits,
        # breaking benign correlations mainly on priv+persist+evasion mix, Markov surprise, and kill-chain depth.
        events = _log_uniform(rng, n, 12.0, 140.0)
        hours = _log_uniform(rng, n, 12.0, 96.0)
        x[:, 3] = _trunc_norm(rng, n, 2.0, 0.9, 0.8, 5.0)
        x[:, 4] = _trunc_norm(rng, n, 3.2, 1.8, 0.2, 8.5)
        x[:, 5] = _trunc_norm(rng, n, 2.2, 1.1, 0.7, 6.0)
        x[:, 7] = _beta_scaled(rng, n, 1.0, 10.0, 0.0, 0.22)
        x[:, 8] = _beta_scaled(rng, n, 2.0, 5.5, 0.05, 0.45)
        x[:, 10] = _beta_scaled(rng, n, 3.5, 2.5, 0.25, 0.85)
        x[:, 11] = _beta_scaled(rng, n, 4.5, 1.8, 0.45, 0.95)
        x[:, 12] = _beta_scaled(rng, n, 3.5, 2.5, 0.25, 0.88)
        x[:, 13] = np.log1p(_log_uniform(rng, n, 6.0, 80.0))
        x[:, 14] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 15] = np.log1p(np.ones(n, dtype=np.float32))
        x[:, 16] = np.log1p(rng.choice([1, 2], size=n).astype(np.float32))
        x[:, 17] = np.log1p(rng.choice([1, 2, 3], size=n).astype(np.float32))
        x[:, 18] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.15)
        x[:, 19] = _beta_scaled(rng, n, 0.8, 8.0, 0.0, 0.40)
        x[:, 20] = _beta_scaled(rng, n, 1.4, 5.0, 0.05, 0.65)
        x[:, 21] = np.zeros(n, dtype=np.float32)
        x[:, 22] = _beta_scaled(rng, n, 3.2, 2.2, 0.25, 0.90)
        x[:, 23] = _beta_scaled(rng, n, 3.0, 2.2, 0.20, 0.90)
        x[:, 24] = _trunc_norm(rng, n, 0.35, 0.25, 0.05, 1.2)
        x[:, 25] = _beta_scaled(rng, n, 3.5, 2.2, 0.35, 0.90)
        x[:, 26] = _trunc_norm(rng, n, 4.5, 2.5, 1.0, 12.0)
        x[:, 27] = _beta_scaled(rng, n, 0.3, 20.0, 0.0, 0.15)
        x[:, 28] = _beta_scaled(rng, n, 5.0, 1.6, 0.50, 0.98)
        x[:, 29] = rng.choice([4.0 / 6.0, 5.0 / 6.0, 6.0 / 6.0], size=n).astype(np.float32)
        x[:, 30] = _beta_scaled(rng, n, 2.8, 4.5, 0.14, 0.40)
        x[:, 31] = _beta_scaled(rng, n, 2.0, 5.5, 0.08, 0.30)
        x[:, 32] = _beta_scaled(rng, n, 3.2, 4.0, 0.16, 0.44)
        x[:, 33] = _beta_scaled(rng, n, 2.2, 5.5, 0.08, 0.30)
        x[:, 35] = _beta_scaled(rng, n, 3.0, 2.5, 0.25, 0.90)
        return _finalize_window(rng, x, events, hours, has_history_prob=0.92, privileged_probs=(0.30, 0.55, 0.15))

    raise ValueError(f"Unknown OOD family: {family}")


def generate_datasets(seed: int, scale: float = 1.0) -> dict[str, Any]:
    """Generate stratified train/val/test datasets plus unseen OOD evaluation set."""
    rng = np.random.default_rng(seed)

    # Default scale=1.0 -> 180,020 labeled windows + 5,000 unseen OOD zero-days.
    n_ordinary = int(round(24_000 * scale))
    n_hard_neg_each = int(round(6_000 * scale))  # 8 * 6,000 = 48,000 -> total benign = 72,000
    n_attack_each = int(round(9_820 * scale))    # 11 * 9,820 = 108,020 -> grand total = 180,020
    n_ood_each = int(round(1_000 * scale))       # 5 * 1,000 = 5,000 unseen zero-days

    splits: dict[str, list[np.ndarray]] = {
        "X_train": [],
        "y_train": [],
        "sub_train": [],
        "X_val": [],
        "y_val": [],
        "sub_val": [],
        "X_test": [],
        "y_test": [],
        "sub_test": [],
    }

    def add_group(features: np.ndarray, label: int, sub_name: str) -> None:
        m = len(features)
        perm = rng.permutation(m)
        features = features[perm]
        n_train = int(m * 0.70)
        n_val = int(m * 0.15)
        parts = [
            ("train", features[:n_train]),
            ("val", features[n_train : n_train + n_val]),
            ("test", features[n_train + n_val :]),
        ]
        for split_name, arr in parts:
            splits[f"X_{split_name}"].append(arr)
            splits[f"y_{split_name}"].append(np.full(len(arr), label, dtype=np.int64))
            splits[f"sub_{split_name}"].append(np.full(len(arr), sub_name, dtype=object))

    # Benign routine: ordinary + 8 explicit hard-negative operational archetypes.
    benign_ordinary = _sample_benign_ordinary(rng, n_ordinary)
    add_group(benign_ordinary, 0, "ordinary_routine_user")
    hard_neg_pool: list[np.ndarray] = []
    for arch in HARD_NEGATIVE_ARCHETYPES:
        arr = _sample_hard_negative(rng, arch, n_hard_neg_each)
        hard_neg_pool.append(arr)
        add_group(arr, 0, arch)

    # Generate all 11 attack pools first so we can inject realistic multi-tactic
    # cross-class blending and stealthy benign-boundary overlap!
    attack_pools: dict[int, np.ndarray] = {}
    for class_idx in range(1, NUM_CLASSES):
        cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
        attack_pools[class_idx] = _sample_attack_class(rng, cname, n_attack_each)

    # Neighboring attack pairs that legitimately co-occur in real incidents.
    neighbors: dict[int, tuple[int, ...]] = {
        1: (8, 10),        # credential_stuffing <-> scraping, webhook_replay
        2: (5, 3),         # impossible_travel <-> lateral_token, priv_esc
        3: (6, 7, 9),      # priv_esc <-> persistence, evasion, supply_chain
        4: (11, 8),        # data_exfil <-> insider_slow_burn, scraping
        5: (2, 8, 9),      # lateral_token <-> impossible_travel, scraping, supply_chain
        6: (3, 7, 9),      # persistence <-> priv_esc, evasion, supply_chain
        7: (3, 6, 9),      # defense_evasion <-> priv_esc, persistence, supply_chain
        8: (1, 4, 5),      # scraping <-> stuffing, exfil, lateral_token
        9: (3, 6, 7),      # supply_chain <-> priv_esc, persistence, evasion
        10: (1, 8),        # webhook_replay <-> stuffing, scraping
        11: (4, 3),        # insider_slow_burn <-> data_exfil, priv_esc
    }

    benign_mix_ref = np.concatenate([benign_ordinary[:4000], *[p[:500] for p in hard_neg_pool]], axis=0)

    for class_idx in range(1, NUM_CLASSES):
        cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
        arr = attack_pools[class_idx].copy()

        # 1) 14% attenuated/stealthy samples blended partially toward benign telemetry.
        n_stealth = int(0.14 * n_attack_each)
        if n_stealth > 0:
            b_idx = rng.integers(0, len(benign_mix_ref), size=n_stealth)
            alpha = rng.uniform(0.18, 0.42, size=(n_stealth, 1)).astype(np.float32)
            blended = (1.0 - alpha) * arr[:n_stealth] + alpha * benign_mix_ref[b_idx]
            blended[:, 6] = arr[:n_stealth, 6]
            blended[:, 34] = arr[:n_stealth, 34]
            blended[:, 29] = np.round(np.clip(blended[:, 29], 0.0, 1.0) * 6.0) / 6.0
            arr[:n_stealth] = np.clip(blended, FEATURE_MIN, FEATURE_MAX)

        # 2) 12% multi-tactic blended samples sharing secondary signals with a neighboring attack class.
        n_multi = int(0.12 * n_attack_each)
        if n_multi > 0:
            start = n_stealth
            end = min(n_attack_each, n_stealth + n_multi)
            count = end - start
            nbr_choices = neighbors[class_idx]
            nbr_cls = rng.choice(nbr_choices, size=count)
            nbr_rows = np.empty((count, NUM_FEATURES), dtype=np.float32)
            for idx_k, c_nbr in enumerate(nbr_cls):
                r_idx = int(rng.integers(0, n_attack_each))
                nbr_rows[idx_k] = attack_pools[int(c_nbr)][r_idx]
            beta = rng.uniform(0.18, 0.40, size=(count, 1)).astype(np.float32)
            multi = (1.0 - beta) * arr[start:end] + beta * nbr_rows
            multi[:, 6] = arr[start:end, 6]
            multi[:, 34] = arr[start:end, 34]
            multi[:, 29] = np.round(np.clip(multi[:, 29], 0.0, 1.0) * 6.0) / 6.0
            arr[start:end] = np.clip(multi, FEATURE_MIN, FEATURE_MAX)

        add_group(arr, class_idx, cname)

    out: dict[str, Any] = {}
    for split_name in ("train", "val", "test"):
        X = np.concatenate(splits[f"X_{split_name}"], axis=0)
        y = np.concatenate(splits[f"y_{split_name}"], axis=0)
        sub = np.concatenate(splits[f"sub_{split_name}"], axis=0)
        perm = rng.permutation(len(X))
        out[f"X_{split_name}"] = X[perm]
        out[f"y_{split_name}"] = y[perm]
        out[f"sub_{split_name}"] = sub[perm]

    ood_X_list = []
    ood_sub_list = []
    for fam in OOD_ZERO_DAY_FAMILIES:
        arr = _sample_ood_zero_day(rng, fam, n_ood_each)
        ood_X_list.append(arr)
        ood_sub_list.append(np.full(len(arr), fam, dtype=object))
    out["X_ood"] = np.concatenate(ood_X_list, axis=0)
    out["sub_ood"] = np.concatenate(ood_sub_list, axis=0)
    return out


# ---------------------------------------------------------------------------
# Dual-Head Neural Architectures (Exact Match to Pure-TS Inference Runtime)
# ---------------------------------------------------------------------------


class ResidualPatternClassifier(nn.Module):
    """Head A: 36 -> 96 -> Residual(96) -> 64 -> 12 with LayerNorm + GELU(tanh)."""

    def __init__(self, in_dim: int = NUM_FEATURES, num_classes: int = NUM_CLASSES) -> None:
        super().__init__()
        self.fc_in = nn.Linear(in_dim, 96)
        self.ln_in = nn.LayerNorm(96, eps=LAYERNORM_EPS)
        self.drop_in = nn.Dropout(0.12)

        self.fc_res1 = nn.Linear(96, 96)
        self.ln_res1 = nn.LayerNorm(96, eps=LAYERNORM_EPS)
        self.drop_res = nn.Dropout(0.12)
        self.fc_res2 = nn.Linear(96, 96)
        self.ln_res2 = nn.LayerNorm(96, eps=LAYERNORM_EPS)

        self.fc_mid = nn.Linear(96, 64)
        self.ln_mid = nn.LayerNorm(64, eps=LAYERNORM_EPS)
        self.drop_mid = nn.Dropout(0.10)

        self.fc_out = nn.Linear(64, num_classes)
        self.gelu = nn.GELU(approximate="tanh")

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        h = self.drop_in(self.gelu(self.ln_in(self.fc_in(z))))
        r = self.drop_res(self.gelu(self.ln_res1(self.fc_res1(h))))
        h = self.ln_res2(h + self.fc_res2(r))
        h = self.drop_mid(self.gelu(self.ln_mid(self.fc_mid(h))))
        return self.fc_out(h)


class BenignDenoisingAutoencoder(nn.Module):
    """Head B: 36 -> 48 -> 16 -> 48 -> 36 with LayerNorm + GELU(tanh)."""

    def __init__(self, in_dim: int = NUM_FEATURES) -> None:
        super().__init__()
        self.enc1 = nn.Linear(in_dim, 48)
        self.enc1_ln = nn.LayerNorm(48, eps=LAYERNORM_EPS)
        self.enc2 = nn.Linear(48, 16)
        self.enc2_ln = nn.LayerNorm(16, eps=LAYERNORM_EPS)

        self.dec1 = nn.Linear(16, 48)
        self.dec1_ln = nn.LayerNorm(48, eps=LAYERNORM_EPS)
        self.dec2 = nn.Linear(48, in_dim)
        self.gelu = nn.GELU(approximate="tanh")

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        h = self.gelu(self.enc1_ln(self.enc1(z)))
        latent = self.gelu(self.enc2_ln(self.enc2(h)))
        h = self.gelu(self.dec1_ln(self.dec1(latent)))
        return self.dec2(h)


# ---------------------------------------------------------------------------
# Standardization, Calibration & Composite Scoring Helpers
# ---------------------------------------------------------------------------


def standardize_np(
    x: np.ndarray, mean: np.ndarray, std: np.ndarray, z_clip: float
) -> np.ndarray:
    clamped = np.clip(x, FEATURE_MIN, FEATURE_MAX)
    return np.clip((clamped - mean) / std, -z_clip, z_clip).astype(np.float32)


def calibrate_ae_score_scalar(
    mse: float, p95: float, p99: float, p999: float
) -> float:
    """Monotonic [0, 100] anomaly score calibrated on benign validation percentiles."""
    m = max(0.0, float(mse))
    eps = 1e-9
    if m <= p95:
        return 30.0 * (m / max(p95, eps))
    if m <= p99:
        return 30.0 + 20.0 * ((m - p95) / max(p99 - p95, eps))
    if m <= p999:
        return 50.0 + 25.0 * ((m - p99) / max(p999 - p99, eps))
    scale = max(p999 - p95, 0.25)
    return 75.0 + 25.0 * (1.0 - math.exp(-(m - p999) / scale))


def calibrate_ae_score_vec(
    mse: np.ndarray, p95: float, p99: float, p999: float
) -> np.ndarray:
    return np.array(
        [calibrate_ae_score_scalar(float(v), p95, p99, p999) for v in mse],
        dtype=np.float64,
    )


def composite_anomaly_score_scalar(
    benign_prob: float, ae_anomaly_score: float
) -> tuple[float, int]:
    """Combine calibrated 1 - P(benign) and benign-percentile AE anomaly score."""
    p_cls = max(0.0, min(1.0, 1.0 - float(benign_prob)))
    ae_s = max(0.0, min(100.0, float(ae_anomaly_score)))
    p_ae_excess = max(0.0, min(1.0, (ae_s - 50.0) / 50.0))
    noisy_or = 1.0 - (1.0 - p_cls) * (1.0 - 0.90 * p_ae_excess)
    raw = 100.0 * (0.88 * noisy_or + 0.12 * (ae_s / 100.0))
    raw = max(0.0, min(100.0, raw))
    return raw, int(math.floor(raw + 0.5))


def expected_calibration_error(
    probs: np.ndarray, labels: np.ndarray, n_bins: int = 15
) -> float:
    """Compute top-label Expected Calibration Error (ECE) over equal-width bins."""
    confidences = np.max(probs, axis=1)
    predictions = np.argmax(probs, axis=1)
    accuracies = (predictions == labels).astype(np.float64)

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(labels)
    for b in range(n_bins):
        lo, hi = bin_edges[b], bin_edges[b + 1]
        if b == 0:
            mask = (confidences >= lo) & (confidences <= hi)
        else:
            mask = (confidences > lo) & (confidences <= hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(confidences[mask]))
            avg_acc = float(np.mean(accuracies[mask]))
            ece += (count / n) * abs(avg_acc - avg_conf)
    return float(ece)


# ---------------------------------------------------------------------------
# Training Loops
# ---------------------------------------------------------------------------


def train_classifier(
    X_train_z: np.ndarray,
    y_train: np.ndarray,
    X_val_z: np.ndarray,
    y_val: np.ndarray,
    sub_val: np.ndarray,
    device: torch.device,
    epochs: int = 45,
    batch_size: int = 512,
) -> tuple[ResidualPatternClassifier, float, dict[str, Any]]:
    model = ResidualPatternClassifier().to(device)

    # Slight benign priority to keep hard-negative FPR well below 2%.
    class_weights = torch.ones(NUM_CLASSES, dtype=torch.float32, device=device)
    class_weights[0] = 1.35
    criterion = nn.CrossEntropyLoss(weight=class_weights, label_smoothing=0.01)

    optimizer = torch.optim.AdamW(model.parameters(), lr=2.5e-3, weight_decay=3e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-5)

    train_ds = TensorDataset(
        torch.from_numpy(X_train_z),
        torch.from_numpy(y_train),
    )
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, drop_last=False)

    val_x_t = torch.from_numpy(X_val_z).to(device)
    hard_neg_set = set(HARD_NEGATIVE_ARCHETYPES)
    val_hard_neg_mask = np.array([s in hard_neg_set for s in sub_val], dtype=bool)

    best_score = -1.0
    best_state = None
    best_epoch = 0

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        total_seen = 0
        for bx, by in train_loader:
            bx = bx.to(device, non_blocking=True)
            by = by.to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)
            logits = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(by)
            total_seen += len(by)
        scheduler.step()

        model.eval()
        with torch.no_grad():
            val_logits = model(val_x_t).cpu().numpy()
        val_preds = np.argmax(val_logits, axis=1)
        val_macro_f1 = float(f1_score(y_val, val_preds, average="macro"))
        val_hn_fpr = float(np.mean(val_preds[val_hard_neg_mask] != 0))
        objective = val_macro_f1 - max(0.0, val_hn_fpr - 0.012) * 2.5

        if objective > best_score:
            best_score = objective
            best_epoch = epoch
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch == 1 or epoch % 10 == 0 or epoch == epochs:
            print(
                f"[Head A] epoch {epoch:02d}/{epochs} "
                f"loss={total_loss / max(1, total_seen):.4f} "
                f"val_macro_f1={val_macro_f1:.4f} "
                f"val_hard_neg_fpr={val_hn_fpr * 100:.2f}%"
            )

    assert best_state is not None
    model.load_state_dict(best_state)
    model.eval()

    # Post-hoc temperature scaling on held-out validation split minimizing exact NLL.
    with torch.no_grad():
        val_logits_t = model(val_x_t).detach().cpu()
    val_y_t = torch.from_numpy(y_val)

    raw_probs_val = F.softmax(val_logits_t, dim=-1).numpy()
    ece_val_before = expected_calibration_error(raw_probs_val, y_val)

    log_temp = torch.zeros(1, dtype=torch.float32, requires_grad=True)
    nll_criterion = nn.CrossEntropyLoss()
    lbfgs = torch.optim.LBFGS([log_temp], lr=0.1, max_iter=100, line_search_fn="strong_wolfe")

    def closure() -> torch.Tensor:
        lbfgs.zero_grad()
        temp = torch.exp(log_temp).clamp(0.25, 5.0)
        loss = nll_criterion(val_logits_t / temp, val_y_t)
        loss.backward()
        return loss

    lbfgs.step(closure)
    temperature = float(torch.exp(log_temp).clamp(0.25, 5.0).item())

    cal_probs_val = F.softmax(val_logits_t / temperature, dim=-1).numpy()
    ece_val_after = expected_calibration_error(cal_probs_val, y_val)
    print(
        f"[Head A Calibration] best_epoch={best_epoch} "
        f"temperature={temperature:.5f} "
        f"val_ece_before={ece_val_before:.5f} val_ece_after={ece_val_after:.5f}"
    )

    info = {
        "best_epoch": best_epoch,
        "temperature": temperature,
        "val_ece_before": ece_val_before,
        "val_ece_after": ece_val_after,
    }
    return model.cpu(), temperature, info


def train_autoencoder(
    X_benign_train_z: np.ndarray,
    X_benign_val_z: np.ndarray,
    device: torch.device,
    epochs: int = 60,
    batch_size: int = 512,
) -> tuple[BenignDenoisingAutoencoder, dict[str, float]]:
    model = BenignDenoisingAutoencoder().to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=3.0e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-5)

    train_ds = TensorDataset(torch.from_numpy(X_benign_train_z))
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, drop_last=False)
    val_x_t = torch.from_numpy(X_benign_val_z).to(device)

    best_val_mse = float("inf")
    best_state = None
    best_epoch = 0

    for epoch in range(1, epochs + 1):
        model.train()
        total_loss = 0.0
        total_seen = 0
        for (bx,) in train_loader:
            bx = bx.to(device, non_blocking=True)
            noise = torch.randn_like(bx) * 0.16
            mask = (torch.rand_like(bx) > 0.07).to(bx.dtype)
            corrupted = (bx + noise) * mask
            optimizer.zero_grad(set_to_none=True)
            recon = model(corrupted)
            loss = F.mse_loss(recon, bx)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += float(loss.item()) * len(bx)
            total_seen += len(bx)
        scheduler.step()

        model.eval()
        with torch.no_grad():
            val_recon = model(val_x_t)
            val_mse = float(F.mse_loss(val_recon, val_x_t).item())

        if val_mse < best_val_mse:
            best_val_mse = val_mse
            best_epoch = epoch
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch == 1 or epoch % 15 == 0 or epoch == epochs:
            print(
                f"[Head B] epoch {epoch:02d}/{epochs} "
                f"train_mse={total_loss / max(1, total_seen):.5f} "
                f"val_benign_mse={val_mse:.5f}"
            )

    assert best_state is not None
    model.load_state_dict(best_state)
    model.eval()

    with torch.no_grad():
        val_recon = model(val_x_t)
        per_sample_mse = torch.mean((val_x_t - val_recon) ** 2, dim=1).cpu().numpy()

    thresholds = {
        "p50": float(np.percentile(per_sample_mse, 50.0)),
        "p95": float(np.percentile(per_sample_mse, 95.0)),
        "p99": float(np.percentile(per_sample_mse, 99.0)),
        "p999": float(np.percentile(per_sample_mse, 99.9)),
        "val_mean_mse": float(np.mean(per_sample_mse)),
        "best_epoch": float(best_epoch),
    }
    print(
        f"[Head B Calibration] best_epoch={best_epoch} "
        f"p50={thresholds['p50']:.5f} p95={thresholds['p95']:.5f} "
        f"p99={thresholds['p99']:.5f} p999={thresholds['p999']:.5f}"
    )
    return model.cpu(), thresholds


# ---------------------------------------------------------------------------
# Weight Serialization (Compact Pure-ASCII IEEE-754 Float32 LE Base64)
# ---------------------------------------------------------------------------


def encode_tensor_f32_b64(tensor: torch.Tensor) -> tuple[dict[str, Any], bytes]:
    arr = np.ascontiguousarray(tensor.detach().cpu().numpy(), dtype="<f4")
    raw_bytes = arr.tobytes()
    return (
        {
            "shape": list(arr.shape),
            "b64": base64.b64encode(raw_bytes).decode("ascii"),
        },
        raw_bytes,
    )


def export_model_bundle(
    classifier: ResidualPatternClassifier,
    autoencoder: BenignDenoisingAutoencoder,
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    temperature: float,
    ae_thresholds: dict[str, float],
    metrics_summary: dict[str, Any],
) -> dict[str, Any]:
    cls_keys = [
        ("fc_in_w", classifier.fc_in.weight),
        ("fc_in_b", classifier.fc_in.bias),
        ("ln_in_w", classifier.ln_in.weight),
        ("ln_in_b", classifier.ln_in.bias),
        ("fc_res1_w", classifier.fc_res1.weight),
        ("fc_res1_b", classifier.fc_res1.bias),
        ("ln_res1_w", classifier.ln_res1.weight),
        ("ln_res1_b", classifier.ln_res1.bias),
        ("fc_res2_w", classifier.fc_res2.weight),
        ("fc_res2_b", classifier.fc_res2.bias),
        ("ln_res2_w", classifier.ln_res2.weight),
        ("ln_res2_b", classifier.ln_res2.bias),
        ("fc_mid_w", classifier.fc_mid.weight),
        ("fc_mid_b", classifier.fc_mid.bias),
        ("ln_mid_w", classifier.ln_mid.weight),
        ("ln_mid_b", classifier.ln_mid.bias),
        ("fc_out_w", classifier.fc_out.weight),
        ("fc_out_b", classifier.fc_out.bias),
    ]
    ae_keys = [
        ("enc1_w", autoencoder.enc1.weight),
        ("enc1_b", autoencoder.enc1.bias),
        ("enc1_ln_w", autoencoder.enc1_ln.weight),
        ("enc1_ln_b", autoencoder.enc1_ln.bias),
        ("enc2_w", autoencoder.enc2.weight),
        ("enc2_b", autoencoder.enc2.bias),
        ("enc2_ln_w", autoencoder.enc2_ln.weight),
        ("enc2_ln_b", autoencoder.enc2_ln.bias),
        ("dec1_w", autoencoder.dec1.weight),
        ("dec1_b", autoencoder.dec1.bias),
        ("dec1_ln_w", autoencoder.dec1_ln.weight),
        ("dec1_ln_b", autoencoder.dec1_ln.bias),
        ("dec2_w", autoencoder.dec2.weight),
        ("dec2_b", autoencoder.dec2.bias),
    ]

    hasher = hashlib.sha256()
    cls_tensors: dict[str, Any] = {}
    ae_tensors: dict[str, Any] = {}
    param_count = 0

    for name, tensor in cls_keys:
        encoded, raw = encode_tensor_f32_b64(tensor)
        cls_tensors[name] = encoded
        hasher.update(f"classifier.{name}:".encode("ascii"))
        hasher.update(raw)
        param_count += int(tensor.numel())

    for name, tensor in ae_keys:
        encoded, raw = encode_tensor_f32_b64(tensor)
        ae_tensors[name] = encoded
        hasher.update(f"autoencoder.{name}:".encode("ascii"))
        hasher.update(raw)
        param_count += int(tensor.numel())

    weights_sha256 = hasher.hexdigest()

    bundle = {
        "schema_version": 1,
        "model_version": MODEL_VERSION,
        "dtype": "float32_le_base64",
        "layernorm_eps": LAYERNORM_EPS,
        "activation": "gelu_tanh",
        "architecture": {
            "classifier": "36->96->Residual(96)->64->12 (LayerNorm+GELU)",
            "autoencoder": "36->48->16->48->36 (LayerNorm+GELU, benign-only denoising)",
            "parameter_count": param_count,
            "classifier_parameters": sum(int(t.numel()) for _, t in cls_keys),
            "autoencoder_parameters": sum(int(t.numel()) for _, t in ae_keys),
        },
        "weights_sha256": weights_sha256,
        "trained_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_names": list(BEHAVIORAL_FEATURE_NAMES),
        "pattern_classes": list(BEHAVIORAL_PATTERN_CLASSES),
        "feature_bounds": {
            "min": [round(float(v), 6) for v in FEATURE_MIN],
            "max": [round(float(v), 6) for v in FEATURE_MAX],
            "default": [round(float(v), 6) for v in FEATURE_DEFAULT],
        },
        "normalization": {
            "classifier": {
                "mean": [float(v) for v in cls_mean],
                "std": [float(v) for v in cls_std],
                "z_clip": CLASSIFIER_Z_CLIP,
            },
            "autoencoder": {
                "mean": [float(v) for v in ae_mean],
                "std": [float(v) for v in ae_std],
                "z_clip": AUTOENCODER_Z_CLIP,
            },
        },
        "calibration": {
            "temperature": float(temperature),
            "autoencoder_p50": float(ae_thresholds["p50"]),
            "autoencoder_p95": float(ae_thresholds["p95"]),
            "autoencoder_p99": float(ae_thresholds["p99"]),
            "autoencoder_p999": float(ae_thresholds["p999"]),
            "composite_noisy_or_ae_weight": 0.90,
            "composite_noisy_or_blend": 0.88,
            "composite_ae_base_blend": 0.12,
        },
        "evaluation_summary": {
            "test_macro_f1": round(metrics_summary["test_macro_f1"], 5),
            "test_accuracy": round(metrics_summary["test_accuracy"], 5),
            "test_ece_calibrated": round(metrics_summary["test_ece_calibrated"], 5),
            "hard_negative_fpr": round(metrics_summary["hard_negative_fpr"], 5),
            "ood_autoencoder_auroc": round(metrics_summary["ood_autoencoder_auroc"], 5),
            "ood_composite_auroc": round(metrics_summary["ood_composite_auroc"], 5),
            "known_attack_autoencoder_auroc": round(
                metrics_summary["known_attack_autoencoder_auroc"], 5
            ),
        },
        "weights": {
            "classifier": cls_tensors,
            "autoencoder": ae_tensors,
        },
    }
    return bundle


# ---------------------------------------------------------------------------
# Evaluation & PyTorch Parity Vector Export
# ---------------------------------------------------------------------------


def compute_single_pytorch_reference(
    classifier: ResidualPatternClassifier,
    autoencoder: BenignDenoisingAutoencoder,
    raw_features: np.ndarray,
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    temperature: float,
    ae_thresholds: dict[str, float],
) -> dict[str, Any]:
    """Compute exact PyTorch eval outputs + autograd Input x Gradient attributions."""
    clamped = np.clip(raw_features.astype(np.float32), FEATURE_MIN, FEATURE_MAX)
    z_cls_np = np.clip((clamped - cls_mean) / cls_std, -CLASSIFIER_Z_CLIP, CLASSIFIER_Z_CLIP).astype(
        np.float32
    )
    z_ae_np = np.clip((clamped - ae_mean) / ae_std, -AUTOENCODER_Z_CLIP, AUTOENCODER_Z_CLIP).astype(
        np.float32
    )

    classifier.eval()
    autoencoder.eval()

    z_cls = torch.tensor(z_cls_np, dtype=torch.float32, requires_grad=True)
    logits = classifier(z_cls.unsqueeze(0)).squeeze(0)
    scaled_logits = logits / float(temperature)
    log_probs = F.log_softmax(scaled_logits, dim=-1)
    probs = torch.exp(log_probs)
    pred_idx = int(torch.argmax(probs).item())

    classifier.zero_grad(set_to_none=True)
    log_probs[pred_idx].backward()
    assert z_cls.grad is not None
    grad_z = z_cls.grad.detach().numpy()
    attributions = (grad_z * z_cls_np).tolist()

    with torch.no_grad():
        z_ae = torch.tensor(z_ae_np, dtype=torch.float32)
        recon = autoencoder(z_ae.unsqueeze(0)).squeeze(0).numpy()

    signed_residuals = (z_ae_np - recon).tolist()
    sq_residuals = ((z_ae_np - recon) ** 2).tolist()
    ae_mse = float(np.mean((z_ae_np - recon) ** 2))
    ae_score = calibrate_ae_score_scalar(
        ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"]
    )
    probs_list = probs.detach().numpy().tolist()
    raw_anom, int_anom = composite_anomaly_score_scalar(probs_list[0], ae_score)

    return {
        "features": [float(v) for v in clamped],
        "predicted_class": BEHAVIORAL_PATTERN_CLASSES[pred_idx],
        "predicted_index": pred_idx,
        "confidence": float(probs_list[pred_idx]),
        "benign_probability": float(probs_list[0]),
        "probabilities": [float(p) for p in probs_list],
        "attributions": [float(a) for a in attributions],
        "autoencoder_error": float(ae_mse),
        "autoencoder_anomaly_score": float(ae_score),
        "autoencoder_signed_residuals": [float(r) for r in signed_residuals],
        "autoencoder_squared_residuals": [float(r) for r in sq_residuals],
        "raw_anomaly_score": float(raw_anom),
        "anomaly_score": int_anom,
        "is_ood_anomaly": bool(ae_mse >= ae_thresholds["p999"]),
    }


def evaluate_all(
    classifier: ResidualPatternClassifier,
    autoencoder: BenignDenoisingAutoencoder,
    data: dict[str, Any],
    cls_mean: np.ndarray,
    cls_std: np.ndarray,
    ae_mean: np.ndarray,
    ae_std: np.ndarray,
    temperature: float,
    ae_thresholds: dict[str, float],
    device: torch.device,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    classifier = classifier.to(device).eval()
    autoencoder = autoencoder.to(device).eval()

    X_test = data["X_test"]
    y_test = data["y_test"]
    sub_test = data["sub_test"]
    X_ood = data["X_ood"]
    sub_ood = data["sub_ood"]

    X_test_cls_z = standardize_np(X_test, cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_test_ae_z = standardize_np(X_test, ae_mean, ae_std, AUTOENCODER_Z_CLIP)
    X_ood_cls_z = standardize_np(X_ood, cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_ood_ae_z = standardize_np(X_ood, ae_mean, ae_std, AUTOENCODER_Z_CLIP)

    with torch.no_grad():
        test_logits = classifier(torch.from_numpy(X_test_cls_z).to(device)).cpu()
        test_probs_raw = F.softmax(test_logits, dim=-1).numpy()
        test_probs_cal = F.softmax(test_logits / temperature, dim=-1).numpy()

        test_ae_t = torch.from_numpy(X_test_ae_z).to(device)
        test_recon = autoencoder(test_ae_t)
        test_ae_mse = torch.mean((test_ae_t - test_recon) ** 2, dim=1).cpu().numpy()

        ood_logits = classifier(torch.from_numpy(X_ood_cls_z).to(device)).cpu()
        ood_probs_cal = F.softmax(ood_logits / temperature, dim=-1).numpy()

        ood_ae_t = torch.from_numpy(X_ood_ae_z).to(device)
        ood_recon = autoencoder(ood_ae_t)
        ood_ae_mse = torch.mean((ood_ae_t - ood_recon) ** 2, dim=1).cpu().numpy()

    test_preds = np.argmax(test_probs_cal, axis=1)
    test_macro_f1 = float(f1_score(y_test, test_preds, average="macro"))
    test_weighted_f1 = float(f1_score(y_test, test_preds, average="weighted"))
    test_acc = float(np.mean(test_preds == y_test))
    test_ece_raw = expected_calibration_error(test_probs_raw, y_test)
    test_ece_cal = expected_calibration_error(test_probs_cal, y_test)

    report = classification_report(
        y_test,
        test_preds,
        target_names=list(BEHAVIORAL_PATTERN_CLASSES),
        output_dict=True,
        zero_division=0,
    )

    hard_neg_breakdown: dict[str, dict[str, float]] = {}
    hn_mask_all = np.zeros(len(sub_test), dtype=bool)
    test_ae_scores = calibrate_ae_score_vec(
        test_ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"]
    )
    test_comp_raw = np.array(
        [
            composite_anomaly_score_scalar(float(test_probs_cal[i, 0]), float(test_ae_scores[i]))[0]
            for i in range(len(y_test))
        ],
        dtype=np.float64,
    )

    for arch in HARD_NEGATIVE_ARCHETYPES:
        m = sub_test == arch
        hn_mask_all |= m
        hard_neg_breakdown[arch] = {
            "count": int(np.sum(m)),
            "classifier_fpr": float(np.mean(test_preds[m] != 0)),
            "composite_ge_50_fpr": float(np.mean(test_comp_raw[m] >= 50.0)),
            "mean_anomaly_score": float(np.mean(test_comp_raw[m])),
            "mean_ae_mse": float(np.mean(test_ae_mse[m])),
        }

    overall_hn_fpr = float(np.mean(test_preds[hn_mask_all] != 0))
    overall_benign_mask = y_test == 0
    overall_benign_fpr = float(np.mean(test_preds[overall_benign_mask] != 0))
    ordinary_mask = sub_test == "ordinary_routine_user"
    ordinary_fpr = float(np.mean(test_preds[ordinary_mask] != 0))

    known_attack_mask = y_test > 0
    y_bin_known = (y_test > 0).astype(np.int32)
    known_ae_auroc = float(roc_auc_score(y_bin_known, test_ae_mse))
    known_comp_auroc = float(roc_auc_score(y_bin_known, test_comp_raw))

    ood_ae_scores = calibrate_ae_score_vec(
        ood_ae_mse, ae_thresholds["p95"], ae_thresholds["p99"], ae_thresholds["p999"]
    )
    ood_comp_raw = np.array(
        [
            composite_anomaly_score_scalar(float(ood_probs_cal[i, 0]), float(ood_ae_scores[i]))[0]
            for i in range(len(X_ood))
        ],
        dtype=np.float64,
    )

    benign_ae_mse = test_ae_mse[overall_benign_mask]
    benign_comp_raw = test_comp_raw[overall_benign_mask]
    y_bin_ood = np.concatenate(
        [np.zeros(len(benign_ae_mse), dtype=np.int32), np.ones(len(ood_ae_mse), dtype=np.int32)]
    )
    ood_ae_auroc = float(roc_auc_score(y_bin_ood, np.concatenate([benign_ae_mse, ood_ae_mse])))
    ood_comp_auroc = float(roc_auc_score(y_bin_ood, np.concatenate([benign_comp_raw, ood_comp_raw])))

    ood_breakdown: dict[str, dict[str, float]] = {}
    for fam in OOD_ZERO_DAY_FAMILIES:
        m = sub_ood == fam
        y_fam = np.concatenate(
            [np.zeros(len(benign_ae_mse), dtype=np.int32), np.ones(int(np.sum(m)), dtype=np.int32)]
        )
        ood_breakdown[fam] = {
            "count": int(np.sum(m)),
            "ae_auroc": float(roc_auc_score(y_fam, np.concatenate([benign_ae_mse, ood_ae_mse[m]]))),
            "ae_flag_rate_p99": float(np.mean(ood_ae_mse[m] >= ae_thresholds["p99"])),
            "ae_flag_rate_p999": float(np.mean(ood_ae_mse[m] >= ae_thresholds["p999"])),
            "composite_ge_50_rate": float(np.mean(ood_comp_raw[m] >= 50.0)),
            "mean_anomaly_score": float(np.mean(ood_comp_raw[m])),
            "mean_ae_mse": float(np.mean(ood_ae_mse[m])),
        }

    # Build 16 diverse parity reference vectors on CPU eval mode for TS bit-parity verification.
    classifier_cpu = classifier.cpu().eval()
    autoencoder_cpu = autoencoder.cpu().eval()
    parity_vectors: list[dict[str, Any]] = []

    def add_parity(label: str, sample: np.ndarray) -> None:
        ref = compute_single_pytorch_reference(
            classifier_cpu,
            autoencoder_cpu,
            sample,
            cls_mean,
            cls_std,
            ae_mean,
            ae_std,
            temperature,
            ae_thresholds,
        )
        ref["label"] = label
        parity_vectors.append(ref)

    add_parity("ordinary_routine_user", X_test[np.where(sub_test == "ordinary_routine_user")[0][0]])
    for arch in ("ci_release_bot", "traveling_executive", "healthcheck_poller"):
        candidates = np.where((sub_test == arch) & (test_preds == 0))[0]
        idx = int(candidates[0]) if len(candidates) > 0 else int(np.where(sub_test == arch)[0][0])
        add_parity(f"hard_negative:{arch}", X_test[idx])
    for class_idx in range(1, NUM_CLASSES):
        cname = BEHAVIORAL_PATTERN_CLASSES[class_idx]
        candidates = np.where((y_test == class_idx) & (test_preds == class_idx))[0]
        idx = int(candidates[0]) if len(candidates) > 0 else int(np.where(y_test == class_idx)[0][0])
        add_parity(f"attack:{cname}", X_test[idx])
    add_parity("ood:ai_agent_tool_loop_runaway", X_ood[0])

    cm = confusion_matrix(y_test, test_preds, labels=list(range(NUM_CLASSES))).tolist()

    per_class_metrics = {}
    for cname in BEHAVIORAL_PATTERN_CLASSES:
        entry = report[cname]
        per_class_metrics[cname] = {
            "precision": float(entry["precision"]),
            "recall": float(entry["recall"]),
            "f1": float(entry["f1-score"]),
            "support": int(entry["support"]),
        }

    summary = {
        "model_version": MODEL_VERSION,
        "dataset": {
            "train_samples": int(len(data["y_train"])),
            "val_samples": int(len(data["y_val"])),
            "test_samples": int(len(data["y_test"])),
            "train_benign_samples": int(np.sum(data["y_train"] == 0)),
            "val_benign_samples": int(np.sum(data["y_val"] == 0)),
            "test_benign_samples": int(np.sum(data["y_test"] == 0)),
            "test_attack_samples": int(np.sum(known_attack_mask)),
            "ood_zero_day_samples": int(len(X_ood)),
        },
        "test_macro_f1": test_macro_f1,
        "test_weighted_f1": test_weighted_f1,
        "test_accuracy": test_acc,
        "test_ece_uncalibrated": test_ece_raw,
        "test_ece_calibrated": test_ece_cal,
        "temperature": temperature,
        "ordinary_benign_fpr": ordinary_fpr,
        "overall_benign_fpr": overall_benign_fpr,
        "hard_negative_fpr": overall_hn_fpr,
        "hard_negative_breakdown": hard_neg_breakdown,
        "per_class_metrics": per_class_metrics,
        "autoencoder_thresholds": ae_thresholds,
        "known_attack_autoencoder_auroc": known_ae_auroc,
        "known_attack_composite_auroc": known_comp_auroc,
        "ood_autoencoder_auroc": ood_ae_auroc,
        "ood_composite_auroc": ood_comp_auroc,
        "ood_breakdown": ood_breakdown,
        "confusion_matrix": cm,
    }
    return summary, parity_vectors


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train Panoptes Dual-Head Behavioral Intelligence ML models."
    )
    parser.add_argument(
        "--device",
        choices=("auto", "cuda", "cpu"),
        default="auto",
        help="Training device (default: auto).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261228,
        help="Deterministic random seed (default: 20261228).",
    )
    parser.add_argument(
        "--scale",
        type=float,
        default=1.0,
        help="Dataset size scale factor (1.0 = 180,020 labeled + 5,000 OOD windows).",
    )
    parser.add_argument(
        "--cls-epochs",
        type=int,
        default=45,
        help="Classifier epochs (default: 45).",
    )
    parser.add_argument(
        "--ae-epochs",
        type=int,
        default=60,
        help="Autoencoder epochs (default: 60).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=512,
        help="Mini-batch size (default: 512).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="packages/core/src/behavioral-model-weights.json",
        help="Output path for exported model weights JSON.",
    )
    parser.add_argument(
        "--parity-out",
        type=str,
        default="",
        help="Optional output path for PyTorch parity test vectors JSON.",
    )
    parser.add_argument(
        "--metrics-out",
        type=str,
        default="",
        help="Optional output path for full evaluation metrics JSON.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    t0 = time.time()

    if args.device == "auto":
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    elif args.device == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError(
                "CUDA requested via --device cuda, but torch.cuda.is_available() is False."
            )
        device = torch.device("cuda")
    else:
        device = torch.device("cpu")

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    if device.type == "cuda":
        torch.cuda.manual_seed_all(args.seed)
        gpu_name = torch.cuda.get_device_name(0)
        print(f"Training on CUDA GPU: {gpu_name} (PyTorch {torch.__version__})")
    else:
        print(f"Training on CPU (PyTorch {torch.__version__})")

    print(f"Generating synthetic behavioral datasets (seed={args.seed}, scale={args.scale})...")
    data = generate_datasets(seed=args.seed, scale=args.scale)
    print(
        f"Dataset ready: train={len(data['y_train'])}, val={len(data['y_val'])}, "
        f"test={len(data['y_test'])}, ood={len(data['X_ood'])}"
    )

    X_train_clamped = np.clip(data["X_train"], FEATURE_MIN, FEATURE_MAX)
    cls_mean = np.mean(X_train_clamped, axis=0).astype(np.float32)
    cls_std = np.maximum(np.std(X_train_clamped, axis=0), 1e-3).astype(np.float32)

    benign_train_mask = data["y_train"] == 0
    benign_val_mask = data["y_val"] == 0
    X_benign_train = X_train_clamped[benign_train_mask]
    ae_mean = np.mean(X_benign_train, axis=0).astype(np.float32)
    ae_std = np.maximum(np.std(X_benign_train, axis=0), 0.08).astype(np.float32)

    X_train_cls_z = standardize_np(data["X_train"], cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_val_cls_z = standardize_np(data["X_val"], cls_mean, cls_std, CLASSIFIER_Z_CLIP)
    X_benign_train_ae_z = standardize_np(
        data["X_train"][benign_train_mask], ae_mean, ae_std, AUTOENCODER_Z_CLIP
    )
    X_benign_val_ae_z = standardize_np(
        data["X_val"][benign_val_mask], ae_mean, ae_std, AUTOENCODER_Z_CLIP
    )

    print("Training Head A: Calibrated Residual MLP Pattern Classifier...")
    classifier, temperature, cls_cal_info = train_classifier(
        X_train_cls_z,
        data["y_train"],
        X_val_cls_z,
        data["y_val"],
        data["sub_val"],
        device=device,
        epochs=args.cls_epochs,
        batch_size=args.batch_size,
    )

    print("Training Head B: Benign-Only Denoising Autoencoder...")
    autoencoder, ae_thresholds = train_autoencoder(
        X_benign_train_ae_z,
        X_benign_val_ae_z,
        device=device,
        epochs=args.ae_epochs,
        batch_size=args.batch_size,
    )

    print("Running full held-out test and OOD zero-day evaluation...")
    metrics_summary, parity_vectors = evaluate_all(
        classifier,
        autoencoder,
        data,
        cls_mean,
        cls_std,
        ae_mean,
        ae_std,
        temperature,
        ae_thresholds,
        device=device,
    )
    metrics_summary["training"] = {
        "device_type": device.type,
        "seed": args.seed,
        "scale": args.scale,
        "cls_epochs": args.cls_epochs,
        "ae_epochs": args.ae_epochs,
        "batch_size": args.batch_size,
        "cls_calibration": cls_cal_info,
        "elapsed_seconds": round(time.time() - t0, 2),
    }

    bundle = export_model_bundle(
        classifier,
        autoencoder,
        cls_mean,
        cls_std,
        ae_mean,
        ae_std,
        temperature,
        ae_thresholds,
        metrics_summary,
    )

    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    serialized = json.dumps(bundle, indent=2, ensure_ascii=True) + "\n"
    with open(args.output, "w", encoding="ascii") as f:
        f.write(serialized)
    size_kb = len(serialized.encode("ascii")) / 1024.0

    if args.parity_out:
        with open(args.parity_out, "w", encoding="ascii") as f:
            json.dump(parity_vectors, f, indent=2, ensure_ascii=True)
            f.write("\n")

    if args.metrics_out:
        with open(args.metrics_out, "w", encoding="ascii") as f:
            json.dump(metrics_summary, f, indent=2, ensure_ascii=True)
            f.write("\n")

    print("\n=== Evaluation Summary ===")
    print(f"Model version:                {MODEL_VERSION}")
    print(f"Weights SHA-256:              {bundle['weights_sha256']}")
    print(f"Exported JSON size:           {size_kb:.1f} KB")
    print(f"Test Macro-F1:                {metrics_summary['test_macro_f1']:.4f} (target >= 0.94)")
    print(f"Test Accuracy:                {metrics_summary['test_accuracy']:.4f}")
    print(
        f"Test ECE (before -> after):   "
        f"{metrics_summary['test_ece_uncalibrated']:.5f} -> "
        f"{metrics_summary['test_ece_calibrated']:.5f} (target < 0.03)"
    )
    print(
        f"Hard-Negative Benign FPR:     "
        f"{metrics_summary['hard_negative_fpr'] * 100:.2f}% (target < 2.00%)"
    )
    print(
        f"Ordinary Benign FPR:          "
        f"{metrics_summary['ordinary_benign_fpr'] * 100:.2f}%"
    )
    print(
        f"Known-Attack AE AUROC:        "
        f"{metrics_summary['known_attack_autoencoder_auroc']:.4f}"
    )
    print(
        f"OOD Zero-Day AE AUROC:        "
        f"{metrics_summary['ood_autoencoder_auroc']:.4f}"
    )
    print(
        f"OOD Zero-Day Composite AUROC: "
        f"{metrics_summary['ood_composite_auroc']:.4f}"
    )
    print(f"Total elapsed time:           {metrics_summary['training']['elapsed_seconds']:.2f}s")


if __name__ == "__main__":
    main()
