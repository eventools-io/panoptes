# Panoptes Linux eBPF CO-RE Kernel EDR Sensor

Panoptes ships an optional, MIT-licensed, strictly defensive, read-only Linux eBPF CO-RE kernel sensor and zero-dependency Node.js 24 userspace streaming collector.

The sensor is **off by default** in Docker Compose and in the Panoptes Kubernetes Helm chart. It never mutates kernel memory, never injects signals or overrides syscall returns, and never drops into privileged mode.

## Architecture

```text
Linux Kernel (>= 5.8, BTF enabled)
  |
  |-- tracepoint/sched/sched_process_exec         (process lineage, cgroup, mnt/pid/net ns)
  |-- tracepoint/syscalls/sys_enter_openat        (in-kernel sensitive path watch filter)
  |-- tracepoint/syscalls/sys_enter_connect       (IPv4/IPv6 egress + IMDS watch)
  |-- tracepoint/syscalls/sys_enter_ptrace        (process memory inspection telemetry)
  |-- tracepoint/syscalls/sys_enter_setns         (namespace escape telemetry)
  |-- tracepoint/syscalls/sys_enter_mount         (mount escape telemetry)
  |-- tracepoint/syscalls/sys_enter_memfd_create  (fileless execution telemetry)
  |-- tracepoint/syscalls/sys_enter_init_module   (kernel module load telemetry)
  |-- tracepoint/syscalls/sys_enter_finit_module  (modern modprobe load telemetry)
  |-- tracepoint/syscalls/sys_enter_bpf           (unauthorized eBPF prog load/attach telemetry)
  |-- tracepoint/syscalls/sys_enter_io_uring_setup (io_uring syscall-evasion channel telemetry)
  |-- tracepoint/syscalls/sys_enter_userfaultfd   (kernel race / heap-spray primitive telemetry)
  v
BPF_MAP_TYPE_RINGBUF (4 MiB, per-CPU drop/filter counters)
  |
  v
panoptes-ebpf-loader (libbpf CO-RE NDJSON stream)
  OR Cilium Tetragon JSON / Falco JSON / Linux auditd / /proc snapshot
  |
  v
sensor/ebpf/agent.ts (Node.js 24, zero runtime npm dependencies)
  |-- Sliding-window burst deduplicator (PANOPTES_EDR_DEDUP_WINDOW_MS, default 2000 ms)
  |-- O(1) bounded ring queue (drop-oldest backpressure + events_deduped/events_dropped labels)
  |-- SSRF-safe HTTPS/loopback endpoint validator (IMDS unconditionally blocked)
  |-- 0400/0440 bearer token file loader (never logged, forbidden on CLI flags)
  |-- gzip batching + exponential backoff with jitter + graceful SIGTERM flush
  v
Panoptes API: POST /v1/edr/heartbeat & POST /v1/edr/ingest
```

## Requirements

### Native CO-RE eBPF Mode (`PANOPTES_EDR_MODE=ebpf`)

- **Linux kernel >= 5.8** with `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux` readable) and BPF ring buffer (`BPF_MAP_TYPE_RINGBUF`) support.
- **Minimal Linux capabilities only**: `CAP_BPF` and `CAP_PERFMON` (with `cap_drop: [ALL]`, `privileged: false`, `allowPrivilegeEscalation: false`, and `readOnlyRootFilesystem: true`). `CAP_SYS_ADMIN` is NOT required.
- **Read-only kernel mounts**: `/sys/kernel/btf` and `/sys/kernel/tracing` mounted read-only.

### External Adapter Modes (`tetragon`, `falco`, `auditd`, `proc`)

When you already run Cilium Tetragon, Falco, or Linux `auditd`, or when running on kernels without BTF, run `agent.ts` with **zero added Linux capabilities** as non-root UID `1000`:

- `PANOPTES_EDR_MODE=tetragon`: consumes Cilium Tetragon JSON exports (`process_exec`, `process_kprobe`, `process_connect`, `process_tracepoint`) via stdin, FIFO/file, or `unix:///path/to/socket`.
- `PANOPTES_EDR_MODE=falco`: consumes Falco JSON event streams (`--json` / file output / Unix socket).
- `PANOPTES_EDR_MODE=auditd`: consumes Linux `auditd` `type=SYSCALL` / `EXECVE` / `PATH` / `PROCTITLE` lines or JSON records.
- `PANOPTES_EDR_MODE=proc`: polls read-only `/proc/<pid>` snapshots as a portable fallback when kernel tracing is unavailable.
- `PANOPTES_EDR_MODE=auto`: auto-detects native eBPF, Tetragon, Falco, and auditd lines.

## License Posture

- All Panoptes sensor source files (`panoptes_edr.h`, `panoptes_edr.bpf.c`, `panoptes_loader.c`, `agent.ts`, `agent.test.ts`, `Makefile`, `Dockerfile`) are **100% MIT-licensed** with zero runtime npm dependencies and zero GPL or AGPL npm dependencies.
- `panoptes_edr.bpf.c` sets `SEC("license") = "Dual MIT/GPL"`, which is the standard kernel BTF/BPF verifier tag used by MIT-licensed eBPF sensors (such as Cilium and Tetragon) so the Linux kernel verifier allows read-only tracepoint helpers (`bpf_probe_read_user_str`, `bpf_probe_read_kernel_str`).
- The optional standalone C loader binary (`panoptes-ebpf-loader`, compiled from `panoptes_loader.c`) dynamically links at runtime against standard Debian system shared libraries installed in the container image: `libbpf1` (`BSD-2-Clause OR LGPL-2.1`), `libelf1` (`elfutils`, dual-licensed `GPL-2.0-or-later OR LGPL-3.0-or-later`, used via dynamic linkage under `LGPL-3.0-or-later`), and `zlib1g` (`Zlib`). External adapter modes (`tetragon`, `falco`, `auditd`, `proc`) run only the pure-TypeScript Node.js `agent.ts` collector without invoking `panoptes-ebpf-loader`.

## Building Locally

```bash
# Compile CO-RE eBPF bytecode object (portable standalone CO-RE mode)
make -C sensor/ebpf check-bpf

# Optional: generate host vmlinux.h on Linux >= 5.8 and build with full kernel BTF
make -C sensor/ebpf vmlinux
make -C sensor/ebpf USE_VMLINUX=1 bpf loader

# Run collector unit and loopback integration tests
pnpm exec vitest run sensor/ebpf/agent.test.ts
```

## Running with Docker Compose (`compose.edr.yaml`)

1. Provision a least-privilege EDR collector bearer token in a `0400` host file:

```bash
umask 077
printf '%s\n' '<collector-token>' > ./edr-token.private
chmod 0400 ./edr-token.private
```

2. Layer the opt-in `compose.edr.yaml` overlay alongside `compose.yaml`:

```bash
docker compose -f compose.yaml -f compose.edr.yaml up -d --build edr-sensor
```

To stream from Tetragon or Falco instead of attaching native tracepoints:

```bash
PANOPTES_EDR_MODE=tetragon PANOPTES_EDR_INPUT=/var/run/cilium/tetragon.json \
  docker compose -f compose.yaml -f compose.edr.yaml up -d edr-sensor
```

## Running on Kubernetes (Opt-in Helm DaemonSet)

The Helm chart disables the EDR DaemonSet by default (`edr.enabled: false`). Enable it explicitly with a pre-created Kubernetes Secret holding the collector token:

```bash
kubectl create secret generic panoptes-edr-token \
  --namespace panoptes \
  --from-literal=token='<collector-token>'

helm upgrade --install panoptes ./charts/panoptes \
  --namespace panoptes \
  --set database.existingSecret=panoptes-db \
  --set edr.enabled=true \
  --set edr.tokenExistingSecret=panoptes-edr-token
```

For Tetragon or Falco sidecar/stream mode with strictly non-root UID `1000` and zero added Linux capabilities:

```bash
helm upgrade --install panoptes ./charts/panoptes \
  --namespace panoptes \
  --set database.existingSecret=panoptes-db \
  --set edr.enabled=true \
  --set edr.mode=tetragon \
  --set edr.tokenExistingSecret=panoptes-edr-token
```

## Security Controls

- **Read-only defensive posture**: zero packet drops, zero process kills, zero kernel memory writes, zero offensive payloads.
- **Secret hygiene**: bearer tokens are loaded exclusively from `0400`/`0440` secret files (`PANOPTES_EDR_TOKEN_FILE`), forbidden on CLI flags, and scrubbed from all error and diagnostic output.
- **SSRF guard**: remote endpoints require `https://` resolving to public IPs; plaintext `http://` is restricted to loopback or explicit cluster-internal opt-in (`PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT=true` + `PANOPTES_EDR_ALLOWED_HOSTS`). Cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `fe80::/10`, `::ffff:169.254.169.254`, `::ffff:100.100.100.200`) and HTTP `3xx` redirects are unconditionally blocked, and every delivery re-validates DNS and pins the connect socket to the validated IP to prevent DNS-rebinding TOCTOU.
