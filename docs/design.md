# latscope design

Trimmed from the v1 design spec: intent, architecture, kernel side and userspace side.

## Intent

`latscope` is a zero-instrumentation latency observability agent for Linux, written in Go on eBPF. It answers "which process is slow, and is it the kernel (syscalls) or the network (TCP)?" without touching the target application.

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
- Kernels without BTF (core features need amd64 >= 5.8 / arm64 >= 6.0; RTT and accept-side attribution need amd64 >= 5.17 / arm64 >= 6.0) or non-Linux hosts.
- Windows/macOS native support (macOS used only as dev host via Docker Desktop).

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
