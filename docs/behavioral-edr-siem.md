# Behavioral ML, smart WAF mitigations, eBPF EDR, and partitioned SIEM

[Operator handbook](README.md) / [Alerts and cases](incidents.md) / [Findings and work queues](workflow.md) / [Telemetry intake](telemetry.md) / [Operator CLI](cli.md)

Panoptes includes four tightly integrated, strictly defensive, deterministic-first security operations subsystems built on PostgreSQL 17 and Node.js 24:

1. **Local Zero-Egress Behavioral ML and Pattern Intelligence (`panoptes-behavioral-v1.0.0`)** -- Sub-millisecond, `$0.00` local neural + statistical anomaly detection with analytical feature attributions, Markov kill-chain surprise, beaconing cadence analysis, and multi-actor campaign correlation.
2. **Smart Multi-Vendor WAF Mitigations and Paired Root-Cause Remediation Follow-Ups** -- Deterministic temporary perimeter rule suggestions across 5 WAF providers, explicitly framed as **Temporary Mitigations (never remediations)** and atomically paired with tracked root-cause fixes and post-fix WAF retirement reminders.
3. **Opt-In Linux eBPF CO-RE Kernel EDR (`sensor/ebpf/`)** -- Strictly read-only, MIT-licensed Linux eBPF sensor (plus Cilium Tetragon, Falco, Linux `auditd`, `/proc`, and `osquery` adapters) with 16 deterministic kernel rules, process lineage reconstruction, and runtime-to-finding correlation.
4. **High-Volume Partitioned PostgreSQL 17 SIEM (`POST /v1/siem/ingest`)** -- Linear-time zero-ReDoS parsing across 6 log formats, native daily UTC range partitions with a mandatory 7-day retention floor, atomic hourly rollups, IOC matching, declarative zero-regex correlation rules, and cross-layer attack stories.

Every telemetry collector, scanner engine, and external integration starts **off** by default. All four subsystems run 100% deterministically with zero external LLM calls, zero cloud egress, and explicit human ownership over triage and closure decisions.

## Local zero-egress behavioral ML and pattern intelligence

Panoptes pairs its deterministic detection rules and statistical baselines with an embedded, locally executed dual-head neural model (`panoptes-behavioral-v1.0.0`) documented in the [Behavioral Intelligence Model Card](../scripts/ml/MODEL_CARD.md).

### Model architecture and invariants

| Property                  | Specification                                                                                                                                         |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Model version**         | `panoptes-behavioral-v1.0.0` (MIT-licensed, deterministic seed `20261228`)                                                                            |
| **Weights artifact**      | `packages/core/src/behavioral-model-weights.json` (~192 KB pure-ASCII JSON, IEEE-754 float32 base64 tensors, SHA-256 integrity verified at load time) |
| **Runtime engine**        | `packages/core/src/behavioral-ml.ts` (zero external runtime dependencies, zero Python runtime, `~0.10 ms` per window, `$0.00` per inference)          |
| **Total parameters**      | `35,232` (`29,868` calibrated residual MLP classifier + `5,364` benign-only denoising autoencoder)                                                    |
| **Shared feature vector** | 36 domain-clamped behavioral features covering velocity, MAD z-score, entropy, circadian/off-hours drift, beaconing, Markov surprise, and kill-chain  |
| **Head A (Classifier)**   | Residual MLP over 12 behavioral pattern classes with temperature scaling (`T = 0.77049`) and exact analytical chain-rule top-5 feature attributions   |
| **Head B (Autoencoder)**  | Benign-only denoising autoencoder calibrated on held-out benign validation MSE percentiles (`p99.9` triggers `is_ood_anomaly = true` for zero-days)   |
| **Decision boundary**     | Assistive investigative signal only; never auto-closes findings, never executes automated containment, and never overrides human triage               |

### 12 behavioral pattern classes

Head A classifies 36-feature subject windows (`24h`, `7d`, `30d`, `90d`) across `benign_routine` and 11 defensive threat classes:

- `credential_stuffing_spray`
- `impossible_travel_hijack`
- `privilege_escalation_chain`
- `data_exfiltration_staging`
- `lateral_token_abuse`
- `persistence_backdoor_install`
- `defense_evasion_tamper`
- `automated_scraping_beaconing`
- `supply_chain_deploy_abuse`
- `webhook_replay_flood`
- `insider_slow_burn_drift`

All metrics reported in the [Model Card](../scripts/ml/MODEL_CARD.md) (held-out synthetic macro-F1 `0.9980`, temperature-scaled ECE `0.00043`, hard-negative benign FPR `0.00%` classifier / `0.06%` composite `>= 50`, and unseen synthetic OOD AUROC `1.0000`) are measured on synthetic behavioral distributions; operators should always review behavioral insights alongside deterministic alerts and organizational context.

### Statistical engine, 31 detection rules, and 32 playbooks

`packages/core/src/behavioral-patterns.ts` computes 36 statistical and sequence features per subject (`user`, `api_key`, `share_link`, `network`, `target`), including:

- **90-day baseline velocity and MAD z-score** with explicit cold-start handling (`has_baseline_history = 0` defaults neutral rather than firing false alarms on new accounts).
- **Markov action-transition surprise** and **MITRE ATT&CK kill-chain stage depth**.
- **Circadian off-hours drift**, **inter-arrival coefficient of variation**, **beaconing periodicity regularity**, and **Haversine impossible-travel scoring**.
- **Multi-actor campaign correlation** (`behavioral_campaigns`) linking coordinated actors that share source infrastructure, user agents, or targets inside a source.

Panoptes ships **31 built-in YAML detection rules** (`rules/detections/*.yaml`, including 8 behavioral rules: `api_key_multi_network_abuse`, `automated_target_enumeration`, `credential_stuffing_spray`, `defense_evasion_rls_and_mfa`, `impossible_travel_session_jump`, `off_hours_bulk_exfiltration`, `persistence_key_after_role_change`, and `privilege_to_delete_destructive_chain`) paired with **32 playbooks** (`rules/playbooks/*.yaml`).

### Capabilities and console views

- **Background analysis:** Worker job `behavior.analyze` (also callable via REST `behavior.analyze` with `run` scope) evaluates recent activity and updates `behavioral_profiles`, `behavioral_campaigns`, and `behavioral_insights`.
- **Read-only REST and MCP tools:** `behavior.model_info` (`behavior_model_info`), `behavior.insights_list` (`behavior_insights_list`), `behavior.insight_get` (`behavior_insight_get`), `behavior.profiles_list` (`behavior_profiles_list`), `behavior.profile_get` (`behavior_profile_get`), and `behavior.campaigns_list` (`behavior_campaigns_list`).
- **Triage actions (REST and browser only, `mcp: false`):** `behavior.insight_review` (`open`, `acknowledged`, `dismissed`) and `behavior.insight_promote` (creates an investigation case citing the ML pattern class, composite anomaly score, top attributions, and MITRE techniques).
- **Web console:** Embedded inside **Detection -> Detections** (`/detections`), **Detection -> Cases** (`/cases`, under **Behavioral intelligence**), and **Inventory -> Identities** (`/identities`) without adding extra sidebar routes.

## Smart multi-vendor WAF mitigations and remediation follow-ups

Panoptes generates deterministic, copy-ready temporary WAF and edge rule suggestions from finding evidence while strictly enforcing a permanent separation between **temporary perimeter mitigation** and **root-cause remediation**.

### Non-negotiable framing: temporary mitigation only, never a remediation

1. **Never closes a finding:** Recording, enabling, or enforcing a WAF rule (`mitigations.create`, `mitigations.update_mode`) never sets `findings.status = 'fixed'`, never sets `resolved_at`, and never pauses work-queue or compliance framework remediation SLA clocks.
2. **Honest non-applicable gating:** `suggestWafMitigations()` (`packages/core/src/waf-mitigations.ts`) inspects finding evidence, rule IDs, CWEs, and routes before generating rules. For non-HTTP or non-perimeter findings (such as leaked repository secrets, IaC misconfigurations, local CLI bugs, or internal batch jobs), Panoptes explicitly reports `applicable: false` with a clear technical explanation rather than inventing a misleading WAF rule -- while still producing a concrete **Root-Cause Remediation Follow-Up** blueprint.
3. **Audit-first rollout and bounded TTLs:** Every generated provider rule ships with both an **Audit / Log** expression (recommended initial rollout to observe false positives) and an **Enforce / Block** expression, explicit false-positive risk (`low`, `medium`, `high`), documented coverage gaps, and severity-tiered expiry ceilings:
   - `critical`: max **30 days**
   - `high`: max **60 days**
   - `medium`, `low`, `info`: max **90 days** (hard database constraint `finding_mitigations_ttl_check`: `expires_at <= created_at + interval '2160 hours'`)
4. **Mandatory atomic follow-up pairing:** Calling `mitigations.create` atomically pairs the temporary mitigation with either an existing open `remediation_followups` record on the same finding or a newly created root-cause follow-up inside the same PostgreSQL transaction.
5. **No WAF-only verification:** `followups.update` refuses `status = 'verified_fixed'` if `verification_evidence.waf_only` is `true` or if verification evidence is missing on an unfixed finding.
6. **Live WAF hit telemetry and post-fix WAF retirement:**
   - `mitigations.telemetry` (`mitigations_telemetry`) analyzes live `waf_http` SIEM events for a recorded rule over a bounded window to report scoped traffic volume, rule hits, estimated false positives, top source IPs, and promotion/retirement readiness.
   - When a finding is triaged to `fixed` while an `audit_only` or `enforcing` WAF mitigation remains active, Panoptes automatically flags `waf_cleanup_required = true` on linked `remediation_followups` records so operators remember to retire the temporary edge rule (`mitigations.update_mode` -> `retired` with a required `retirement_reason`) after the root-cause fix is verified in production.

### Supported WAF providers and attack classes

- **5 native WAF rule generators** (`NATIVE_WAF_PROVIDERS`): **Cloudflare** (`cloudflare`), **AWS WAFv2** (`aws_waf`), **ModSecurity / OWASP CRS** (`modsecurity`), **Nginx** (`nginx`), and **Google Cloud Armor** (`cloud_armor`), plus `other` when recording custom edge controls (`waf_rule`, `rate_limit`, `edge_block`, `feature_flag`, `network_acl`).
- **15 HTTP attack classes:** `sql_injection`, `cross_site_scripting`, `ssrf`, `path_traversal`, `command_injection_rce`, `xxe_xml_injection`, `auth_bypass_missing_auth`, `credential_stuffing_rate_abuse`, `open_redirect`, `graphql_abuse`, `sensitive_endpoint_exposure`, `deserialization_prototype_pollution`, `crlf_header_smuggling`, `cors_csrf_guard`, and `cve_http_virtual_patch`.

### Offline CLI preview, capabilities, and console views

- **Offline CLI (`panoptes waf-suggest`):** Preview temporary WAF rules and mandatory root-cause follow-up blueprints offline from SARIF 2.1.0 or findings JSON with zero network or LLM calls (see [Operator CLI](cli.md#temporary-waf-mitigation-preview-panoptes-waf-suggest)):
  ```sh
  pnpm panoptes waf-suggest --sarif panoptes-native.sarif --provider cloudflare --format markdown
  ```
- **Read-only REST and MCP tools:** `findings.waf_suggest` (`findings_waf_suggest`), `mitigations.list` (`mitigations_list`), `mitigations.telemetry` (`mitigations_telemetry`), and `followups.list` (`followups_list`).
- **Triage actions (REST and browser only, `mcp: false`):** `mitigations.create`, `mitigations.update_mode`, `followups.create`, and `followups.update`.
- **Web console:** Rendered on every finding detail screen (`/findings/:id` with **Temporary WAF mitigation** and **Root-cause remediation follow-up** cards) and tracked queue-wide under **My work -> Follow-ups** (`/work`).

## Opt-in Linux eBPF CO-RE kernel EDR

Panoptes includes an optional, MIT-licensed, strictly defensive, read-only Linux eBPF CO-RE kernel sensor and Node.js 24 streaming userspace collector under [sensor/ebpf/](../sensor/ebpf/README.md). It is **off by default** in Docker Compose and Kubernetes.

### Kernel tracepoints, adapters, and license discipline

- **9 read-only Linux kernel tracepoints** (Linux kernel `>= 5.8` with `CONFIG_DEBUG_INFO_BTF=y`, streaming over a 4 MiB `BPF_MAP_TYPE_RINGBUF`):
  - `tracepoint/sched/sched_process_exec`
  - `tracepoint/syscalls/sys_enter_openat`
  - `tracepoint/syscalls/sys_enter_connect`
  - `tracepoint/syscalls/sys_enter_ptrace`
  - `tracepoint/syscalls/sys_enter_setns`
  - `tracepoint/syscalls/sys_enter_mount`
  - `tracepoint/syscalls/sys_enter_memfd_create`
  - `tracepoint/syscalls/sys_enter_init_module`
  - `tracepoint/syscalls/sys_enter_finit_module`
- **Multi-producer external adapters:** When running Cilium **Tetragon**, **Falco**, Linux **`auditd`**, **`osquery`**, or **`/proc`** fallback (or on kernels without BTF), set `PANOPTES_EDR_MODE=tetragon|falco|auditd|proc|auto` to run with **zero added Linux capabilities** as non-root UID `1000`.
- **Hardened container and license posture:** Native eBPF mode drops all capabilities (`cap_drop: [ALL]`), adds only `CAP_BPF` and `CAP_PERFMON` (no `privileged: true`, no `CAP_SYS_ADMIN`), mounts `/sys/kernel/btf` and `/sys/kernel/tracing` read-only, uses `readOnlyRootFilesystem: true`, and never kills processes, drops packets, or mutates kernel memory. All Panoptes sensor code is MIT-licensed (`SEC("license") = "Dual MIT/GPL"` standard kernel verifier tag for read-only tracepoint helpers), and the optional C loader dynamically links against system OS libraries (`libbpf1` `BSD-2-Clause OR LGPL-2.1`, `libelf1` `LGPL-3.0-or-later`, and `zlib1g`) with zero GPL/AGPL npm runtime dependencies.

### 16 deterministic kernel rules, lineage trees, and runtime-to-finding correlation

`packages/core/src/edr.ts` evaluates **16 built-in deterministic kernel detection rules** on ingested telemetry, reconstructs process lineage trees (up to depth 64), and links runtime hits to matching open code/image/cloud findings:

| Rule ID                              | Runtime behavior detected                                        |
| ------------------------------------ | ---------------------------------------------------------------- |
| `edr:container_escape_ns_mount`      | Container namespace (`setns`) or mount escape attempt            |
| `edr:docker_socket_access`           | Direct access to the host Docker or containerd control socket    |
| `edr:fileless_memfd_exec`            | Fileless execution via `memfd_create`                            |
| `edr:k8s_serviceaccount_token_theft` | Unexpected read of Kubernetes ServiceAccount token files         |
| `edr:credential_file_access`         | Sensitive host credential or secret file read                    |
| `edr:web_or_db_spawns_shell`         | Web server, runtime, or database spawning an interactive shell   |
| `edr:reverse_shell_network_pattern`  | Shell or interpreter outbound reverse-shell connection pattern   |
| `edr:cloud_imds_metadata_access`     | Workload egress to cloud instance metadata (`169.254.169.254`)   |
| `edr:ptrace_process_injection`       | Cross-process memory inspection or `ptrace` attachment           |
| `edr:kernel_module_load`             | Runtime kernel module insertion (`init_module`/`finit_module`)   |
| `edr:tmp_or_shm_binary_exec`         | Binary execution from `/tmp`, `/dev/shm`, or writable temp paths |
| `edr:privilege_escalation_uid0`      | Unexpected transition to UID `0` privilege                       |
| `edr:persistence_cron_or_systemd`    | Cron or systemd persistence path access/modification             |
| `edr:cryptominer_stratum_activity`   | Cryptominer binary or Stratum pool egress pattern                |
| `edr:defense_evasion_log_tamper`     | Security or audit log truncation/tampering activity              |
| `edr:sensitive_env_harvest`          | Bulk `/proc/*/environ` or host secret environment harvesting     |

### Opt-in deployment and intake endpoints

- **Docker Compose (`compose.edr.yaml`):** Place a least-privilege EDR collector or `run`-scoped non-CI bearer token in a `0400` host file (`./edr-token.private`) and layer [compose.edr.yaml](../compose.edr.yaml):
  ```sh
  docker compose -f compose.yaml -f compose.edr.yaml up -d --build edr-sensor
  ```
- **Kubernetes Helm DaemonSet (`edr.enabled: false` by default):** Enable explicitly in [charts/panoptes/values.yaml](../charts/panoptes/values.yaml) with a pre-created Kubernetes Secret (`edr.tokenExistingSecret`). See [sensor/ebpf/README.md](../sensor/ebpf/README.md) and [Kubernetes deployment](kubernetes.md).
- **HTTP intake endpoints (collector or `run`-scoped non-CI Bearer token only; blocked on gateway public browser listeners):**
  - `POST /v1/edr/heartbeat` -- Uncompressed `application/json`, max 64 KiB; registers/updates `edr_sensors`.
  - `POST /v1/edr/ingest` -- `application/json`, `application/x-ndjson`, or `application/ndjson`, optional `gzip`, max 5 MiB (before and after decompression) and 5,000 events per batch.
- **Read-only REST and MCP tools:** `edr.sensors_list` (`edr_sensors_list`), `edr.detections_list` (`edr_detections_list`), and `edr.events_search` (`edr_events_search`).
- **Triage and ingest (REST and browser only, `mcp: false`):** `edr.heartbeat`, `edr.ingest`, and `edr.detection_update` (supports promoting a runtime detection into a tracked case).
- **Web console:** Integrated under **Inventory -> Cloud & K8s posture -> Runtime EDR (eBPF)** (`/cloud-posture`).

## High-volume partitioned PostgreSQL 17 SIEM

Panoptes includes a native high-volume SIEM ingestion and correlation pipeline built on PostgreSQL 17 declarative range partitioning without requiring a separate JVM search cluster.

### Ingestion endpoint and 6 zero-ReDoS parsers

- **Endpoint:** `POST /v1/siem/ingest` (collector or `run`-scoped non-CI Bearer token; served on standalone desks and the separated private client listener `PANOPTES_ACCESS_CLIENT_PORT`, blocked on gateway public browser listeners).
- **Wire limits:** Accepts `application/json`, `application/x-ndjson`, `application/ndjson`, and `text/plain` with optional `Content-Encoding: gzip`. Enforces a strict **10 MiB** cap before and after gzip decompression (blocking decompression bombs with HTTP `413`) and at most **10,000 records** per batch.
- **6 linear-time zero-ReDoS parsers** (`format=auto|ocsf|cef|syslog|cloud_audit|waf_http|k8s_audit` in `packages/core/src/siem.ts`):
  1. **OCSF (`ocsf`)** -- Open Cybersecurity Schema Framework JSON records.
  2. **ArcSight CEF (`cef`)** -- Common Event Format key-value lines with escape handling.
  3. **RFC 5424 / RFC 3164 Syslog (`syslog`)** -- Structured and traditional syslog lines.
  4. **Cloud Audit (`cloud_audit`)** -- AWS CloudTrail (`{ "Records": [...] }` or individual records), GCP Audit Logs, and Azure Activity logs.
  5. **WAF / HTTP Edge (`waf_http`)** -- Cloudflare, AWS WAFv2, ModSecurity, Nginx, and Cloud Armor HTTP/WAF logs (directly powering live `mitigations.telemetry` hit verification).
  6. **Kubernetes Audit (`k8s_audit`)** -- Kubernetes API server `audit.k8s.io/v1` events.

### Partitioned storage, retention floor, and rollups

- **Daily UTC partitions (`0089_edr_and_high_volume_siem.sql`):** `siem_events` and `edr_events` are native PostgreSQL 17 `PARTITION BY RANGE (observed_at)` tables with BRIN indexes on `observed_at`, GIN indexes on `tags` and `indicators`, and partial B-tree indexes on high/critical severities and non-null `waf_rule_id`.
- **Hardened `SECURITY DEFINER` lifecycle helpers:**
  - `public.ensure_telemetry_partitions(start_date, days_ahead)` creates daily `siem_events_YYYYMMDD` / `edr_events_YYYYMMDD` partitions up to 90 days ahead, atomically relocates any early-arriving rows from `*_default`, and sets append-only `SELECT, INSERT` grants for `panoptes_app` (zero privileges for `panoptes_scanner` and `PUBLIC`).
  - `public.drop_expired_telemetry_partitions(cutoff_date)` verifies partition inheritance via `pg_catalog.pg_inherits` (preventing decoy-table drops) and enforces a **mandatory 7-day UTC minimum retention floor** regardless of caller cutoff. The worker maintenance cycle (`apps/worker/src/minimize.ts`) pre-creates 14 days ahead and drops partitions older than 30 days.
- **Backup policy:** `scripts/backup.mjs` preserves `edr_sensors`, `edr_detections`, `siem_rollups_hourly`, `siem_iocs`, and `siem_correlation_rules` while excluding raw high-volume partitioned streams (`edr_events`, `siem_events`, and all daily child partitions matched via `pg_inherits`) so disaster-recovery archives stay compact. See [Backup and recovery](recovery.md).

### IOC matching, 14 zero-regex correlation rules, and cross-layer attack stories

- **Structured IOC watchlist (`siem_iocs`):** Deterministic O(1) hash and CIDR matching across `ip`, `cidr`, `domain`, `sha256`, `user_agent`, and `ja3` indicators (`siem.iocs_list`, `siem.ioc_upsert`, `siem.ioc_revoke`).
- **Declarative zero-regex Sigma-style correlation rules (`siem_correlation_rules`):** Ships **14 built-in correlation rules** (`siem:waf_probe_to_origin_5xx`, `siem:cloudtrail_iam_escalation_and_trail_stop`, `siem:cloudtrail_root_console_login`, `siem:k8s_cluster_admin_binding`, `siem:k8s_exec_into_prod_pod`, `siem:k8s_bulk_secret_enumeration`, `siem:distributed_waf_idp_brute_force`, `siem:single_ip_credential_spray`, `siem:mass_storage_object_exfiltration`, `siem:waf_sensitive_file_probe_wave`, `siem:ssh_or_syslog_auth_burst`, `siem:egress_or_dns_ioc_hit`, `siem:waf_sqli_rce_block_spike`, `siem:cloud_public_bucket_exposure`) plus admin-authored custom rules (`siem.rule_save`) evaluated strictly without arbitrary user regexes to eliminate ReDoS risk.
- **Cross-layer attack stories (`siem.attack_stories` / `siem_attack_stories`):** Fuses recent SIEM events, open eBPF kernel EDR detections, behavioral ML insights, and open code/cloud findings sharing host, container, actor, IP, route, or image pivots into unified MITRE ATT&CK kill-chain timelines with temporary mitigation and root-cause remediation guidance.
- **Web console:** Available under **Detection -> Events -> SIEM** (`/events`), alongside existing **Event log** and **Hunt** views.
- **Pairing with external petabyte log lakes:** Organizations that also retain multi-terabyte or petabyte compliance log archives can continue forwarding Panoptes findings, alerts, and cases outbound via sanitized OCSF 1.3.0, CEF, RFC 5424 Syslog, or Splunk HEC (see [Telemetry intake and outbound SIEM export](telemetry.md#outbound-siem-and-security-event-export)).
