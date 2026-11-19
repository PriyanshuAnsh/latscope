# latscope — Design

Date: 2026-11-18
Status: Draft (pending approval)

## Intent

`latscope` is a zero-instrumentation latency observability agent for Linux, written in Go on eBPF. It answers "which process is slow, and is it the kernel (syscalls) or the network (TCP)?" without touching the target application.

**Why:** portfolio flagship aimed at platform / SRE / infra recruiters and interviewers. It must be (1) genuinely useful, (2) demo-able in under a minute, (3) deep enough to discuss for an hour. Polish, benchmarks, and a reproducible demo matter as much as features.

## Goals (v1)

1. Per-process **syscall latency** histograms (by syscall name).
2. Per-process **TCP** signals: retransmit counts, connect latency histogram, smoothed RTT histogram.
3. Two outputs: Prometheus `/metrics` endpoint and a live terminal view (`latscope top`).
4. Filtering by PID, process name (`comm`), and cgroup (container).
5. Measured, published overhead (headline README number).
6. One-command demo: `docker compose up` → latscope + Prometheus + Grafana dashboard + load generator with injected faults.
7. CI that builds, unit-tests, and runs eBPF integration tests.

## Non-goals (v1)

- Disk/block I/O latency (planned v2).
- Distributed tracing, per-request spans, OpenTelemetry traces.
- Kubernetes DaemonSet/Helm packaging (nice v2; v1 is a binary + Docker image).
- Kernels without BTF (< 5.8-ish) or non-Linux hosts.
- Windows/macOS native support (macOS used only as dev host via Docker Desktop).

## Anti-goals (failure even if it "works")

- Hiding or hand-waving overhead. Policy is **measure and publish**, not a hard SLO: report ns added per syscall (getppid loop, worst case) and CPU% of one core for a realistic workload (redis-benchmark) in `docs/benchmarks.md`. Cheap mitigations required regardless: in-kernel early exit for filtered-out tasks and the `--syscalls` allowlist enforced in kernel.
- Unbounded Prometheus cardinality (per-PID labels on by default).
- A thin wrapper around bpftrace/BCC — the eBPF programs and aggregation are our own code.
- A demo that only works on the author's machine.
- Claude/AI listed as git author or co-author anywhere. All commits as Priyanshu Dongre.

## Constraints

- Language: Go (1.26 locally). eBPF C compiled via `cilium/ebpf` `bpf2go`, CO-RE using `vmlinux.h`.
- No cgo in the agent binary.
- Target arch: linux/amd64 and linux/arm64.
- Requires root or `CAP_BPF` + `CAP_PERFMON` (+ `CAP_SYS_RESOURCE` on older kernels).
- Dev host is macOS arm64; eBPF runs inside Docker Desktop's LinuxKit VM (verified: kernel 6.12.76, `/sys/kernel/btf/vmlinux` present, privileged container).
- Supported kernels (documented goal, not CI-verified): amd64 >= 5.8, arm64 >= 6.0 (BPF trampolines/fentry on arm64 landed ~6.0). On kernels lacking fentry, RTT probe and accept-side attribution are disabled with a warning; everything else runs. CI verifies one kernel (GitHub `ubuntu-latest`) plus local Docker Desktop (6.12 arm64). Multi-kernel VM matrix is v2.
- cgroup v2 only for `--cgroup` filter (error clearly on v1).
- Demo-supported hosts: stock Linux with Docker, and Docker Desktop on macOS. `tc netem` requires `sch_netem` + NET_ADMIN; demo detects absence and runs without fault injection, logging why.

## Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| **cilium/ebpf + bpf2go (CO-RE)** | Pure Go, embedded bytecode, easy cross-compile; must write C BPF ourselves | **Chosen** |
| libbpfgo (aqua) | Full libbpf features; requires cgo + libbpf, painful cross-compile | Rejected |
| bpftrace / BCC wrapper | Fast to prototype; shallow, Python/runtime deps, weak portfolio signal | Rejected |

## Architecture

```
 kernel                                   userspace (Go, single binary)
 ┌─────────────────────────────┐          ┌──────────────────────────────────┐
 │ tp/raw_syscalls/sys_enter ──┐│          │ loader: load+attach, set filters │
 │ tp/raw_syscalls/sys_exit  ──┼┼─> maps ─>│ collector: poll maps every N s   │
 │ tp/tcp/tcp_retransmit_skb ──┤│          │   → delta-encode → model         │
 │ tp/sock/inet_sock_set_state ┤│          │ exporters:                       │
 │ fentry/tcp_rcv_established ─┘│          │   prometheus /metrics            │
 │ filter map (pid/comm/cgroup) │          │   `top` TUI                      │
 └─────────────────────────────┘          └──────────────────────────────────┘
```

### Kernel side

**Syscalls**
- `sys_enter`: if task passes filter (early exit otherwise) and syscall id passes the in-kernel allowlist, store `{ts = ktime_get_ns(), syscall_id}` in `start` map keyed by `tid`.
- `start` is `BPF_MAP_TYPE_LRU_HASH` (entries orphaned by `exit`/`exit_group`, which never hit `sys_exit`, or by tasks killed mid-syscall are evicted). Additionally `tp/sched/sched_process_exit` deletes the exiting tid's entry.
- `sys_exit`: look up start, compute delta, delete entry, `slot = log2(delta_ns)` (0..63), then in the histogram value increment `buckets[slot]`, `count`, and add `delta` to `sum_ns` (exact sum, so Prometheus `_sum` is accurate rather than a bucket estimate).
- Histogram map: `BPF_MAP_TYPE_PERCPU_HASH` keyed `{u32 tgid; u32 syscall_id}` → `struct hist { u64 buckets[64]; u64 count; u64 sum_ns; }`. Per-CPU avoids atomics; userspace sums across CPUs.
- Process names: `comm` map `tgid → char[16]`, populated from syscall path (process context). Last-write-wins acceptable.
- Map sizes configurable; failed inserts increment a per-map `dropped` counter exposed as a metric.

**TCP — attribution model (key constraint)**
Most TCP events (`tcp_rcv_established`, retransmits, the SYN_SENT→ESTABLISHED transition, accept-side ESTABLISHED) run in **softirq**, where `current`, `bpf_get_current_cgroup_id()` and comm refer to whatever task was interrupted. Therefore:
- An `owner` map `struct sock * → {tgid, comm[16]}` (LRU hash) is the single source of attribution for all TCP programs.
- Owner is registered **only in process context**:
  - client side: `inet_sock_set_state` transition to `TCP_SYN_SENT` (runs in the connecting process's `connect()` syscall);
  - server side: `fexit/inet_csk_accept` (returns the new `struct sock *` in the accepting process). Requires fentry/fexit support; disabled otherwise.
- **Filters (pid/comm/cgroup) are evaluated at registration time**; sockets of non-matching processes are never registered, and TCP programs ignore any `sk` not in `owner`.
- Retransmits/RTT on sockets with no owner entry (e.g. established before latscope started, or kernel sockets) are counted under `comm="[unattributed]"` only when no filter is set; otherwise dropped.
- Entries deleted on `inet_sock_set_state` → `TCP_CLOSE`.

**TCP — signals**
- Retransmits: `tp/tcp/tcp_retransmit_skb` → look up owner by `skaddr` → increment `retrans[tgid]`.
- Connect latency (client only): on SYN_SENT store `{ts}` in `connect_start[sk]` alongside the owner registration; on transition SYN_SENT→ESTABLISHED compute delta, look up owner tgid, update connect histogram (same `struct hist` with exact sum). Failed connects (SYN_SENT→CLOSE) increment `connect_failures_total[tgid]`.
- RTT: `fentry/tcp_rcv_established` reads `tcp_sk(sk)->srtt_us >> 3` via CO-RE, owner lookup, RTT histogram per tgid. Sampled at most once per socket per 100 ms via `rtt_last[sk]` timestamp map (LRU).
- If fentry/fexit unavailable: RTT and accept-side attribution disabled with a warning; client-side connect latency and retransmits still work.

**Filtering**
- Filter config in a single-entry array map: target tgid (0 = any), comm prefix, cgroup id (resolved from a cgroup v2 path in userspace). Checked in syscall programs (process context) and at TCP owner registration only.

### Userspace side (Go)

Packages:
- `cmd/latscope` — cobra CLI: `latscope run` (agent + `/metrics`), `latscope top` (TUI, runs probes itself), `latscope version`.
- `internal/bpf` — bpf2go-generated objects + loader/attach/detach, feature probing.
- `internal/collector` — periodic map reads, per-CPU summing, delta vs previous snapshot, syscall id→name table (per arch; generated from kernel headers into Go source), comm resolution, stale-process eviction (pid gone from /proc → drop after TTL).
- `internal/model` — arch-independent snapshot types (histogram = 64 log2 buckets + count + exact sum_ns).
- `internal/export/prom` — `prometheus/client_golang` custom Collector exposing:
  - `latscope_syscall_latency_seconds` histogram {comm, syscall[, pid]}
  - `latscope_tcp_connect_latency_seconds` histogram {comm[, pid]}
  - `latscope_tcp_rtt_seconds` histogram {comm[, pid]}
  - `latscope_tcp_retransmits_total` counter {comm[, pid]}
  - `latscope_tcp_connect_failures_total` counter {comm[, pid]}
  - `latscope_events_dropped_total` counter {map}
  - log2 buckets mapped to fixed Prometheus bucket boundaries (powers of 2 ns converted to seconds; collapse to ~20 buckets 1µs–10s).
- `internal/tui` — bubbletea table: sortable by p99 / count, toggle syscall vs TCP view, filter by name.

Flags (run): `--listen :9090`, `--interval 5s`, `--pid`, `--comm`, `--cgroup`, `--per-pid`, `--syscalls=read,write,...` (allowlist; default all), `--no-tcp`, `--no-syscalls`, `--max-entries`.

Cardinality guard: hard cap on distinct label sets (default 5000); beyond that, aggregate into `comm="[other]"` and count overflow.

### Packaging & demo

- Multi-stage Dockerfile: builder stage with clang/llvm + Go runs `go generate` (bpf2go) and builds static binary; final image distroless/static. Generated `*_bpfel.o`/`.go` files committed so `go build` works without clang.
- `deploy/compose/`: latscope (privileged, `pid: host`, mounts `/sys/kernel/debug`, `/sys/fs/cgroup`), Prometheus, Grafana with provisioned dashboard JSON, and a demo workload:
  - `slowdisk` service doing fsync-heavy writes,
  - `flakynet` service whose traffic goes through `tc netem` (delay + loss) to show RTT and retransmits.
- `Makefile`: `generate`, `build`, `test`, `itest`, `demo`, `bench`.

### Testing

- Unit tests: collector delta logic, per-CPU summing, bucket mapping, cardinality guard, syscall name table, filter config encoding (pure Go, run on macOS).
- Integration tests (`//go:build integration`, need root on Linux): load programs, spawn known workload (e.g. `nanosleep` loop, local TCP connect to closed/delayed port), assert histograms populated with expected magnitudes. Run locally via `make itest` inside privileged Docker container; in CI on GitHub Actions `ubuntu-latest` with sudo.
- Overhead benchmark (`make bench`): run a syscall-heavy microbenchmark (e.g. `getppid` loop and a `dd`/`redis-benchmark` workload) with and without latscope attached; report ns/syscall overhead and CPU% to `docs/benchmarks.md`.

### Docs (portfolio surface)

- README: one-line pitch, demo GIF, quickstart (`docker run --privileged ...`), metrics table, architecture diagram, overhead numbers, how it's tested.
- `docs/benchmarks.md`, `docs/design.md` (trimmed version of this doc).
- Blog-post-ready writeup is out of scope for the code plan but README should cite real measured numbers.

## Decided by user

- Project #6 (eBPF observability), Go.
- v1 signals: syscalls + TCP; disk later.
- Git: user's identity only (Priyanshu Dongre); no Claude author/co-author trailers.

## Builder's calls (Claude's proposals, accepted in principle)

- Name `latscope`; repo at `/Volumes/Priyanshu/dev/latscope`; Go module path `github.com/PriyanshuAnsh/latscope`.
- Tracepoints over kprobes; in-kernel log2 histograms; per-PID labels opt-in.
- cobra + bubbletea + client_golang as libraries.
- License: MIT.

## Resolved after builder review (Claude's calls)

- TCP covers both client (connect) and server (accept) sockets; attribution via process-context registration, filters applied at registration (see Kernel side).
- Overhead: measure-and-publish, no hard SLO; in-kernel early exits mandatory.
- Kernel support: documented goal (amd64 >= 5.8, arm64 >= 6.0), CI verifies one kernel; multi-kernel matrix deferred to v2.
- Demo hosts: Linux + Docker Desktop macOS; cgroup v2 only; netem optional with graceful degrade.
- Corrections: LRU `start` map + `sched_process_exit` cleanup; exact in-kernel `sum_ns`; arm64 fentry needs ~6.0.

## Left to the builder

- Exact TUI layout and keybindings.
- Grafana dashboard panel layout.
- Exact map sizes / defaults, polling interval default (5s suggested).
- Syscall name table generation method.
- Whether `top` and `run` share one process (both may be enabled via `run --tui`).
