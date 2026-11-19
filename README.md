# latscope

Zero-instrumentation latency observability for Linux: per-process syscall and TCP latency, powered by eBPF.

<!-- ![latscope demo](docs/demo.gif) TODO: record with vhs -->

latscope answers "which process is slow, and is it the kernel (syscalls) or the network (TCP)?" without touching the target application. A single static Go binary loads its own CO-RE eBPF programs, aggregates log2 latency histograms in the kernel, and serves them as Prometheus metrics or a live terminal view.

## Quickstart

Build the image locally and run the agent:

```sh
make image IMG=latscope:latest
docker run --rm --privileged --pid=host -v /sys/kernel/debug:/sys/kernel/debug -v /sys/fs/cgroup:/sys/fs/cgroup:ro -p 127.0.0.1:9090:9090 latscope:latest
curl -s localhost:9090/metrics | grep latscope_
```

Published image: coming soon (ghcr).

`--pid=host` is required: latscope checks process liveness through `/proc`, and warns at startup if it is not in the host PID namespace. The cgroup mount is only needed for `--cgroup`. Note that `--listen` defaults to `:9090` inside the container; the `127.0.0.1` in `-p` keeps it off the network (see Security).

Or bring up the full demo (latscope, Prometheus, Grafana, and a load generator with an fsync-heavy disk workload and a lossy, delayed network):

```sh
make demo        # Grafana http://localhost:3000, Prometheus http://localhost:9091, metrics http://localhost:9090/metrics
make demo-down   # tear down
```

Use `localhost`, not `127.0.0.1`, for Grafana: the demo pins its domain and redirects other host names.

From a checkout on Linux (root or `CAP_BPF` + `CAP_PERFMON`):

```sh
make build
sudo bin/latscope run --listen 127.0.0.1:9090   # Prometheus endpoint
sudo bin/latscope top                           # live terminal view
```

`top` keys: `tab` toggles syscall/TCP view, `s` cycles the sort, `/` filters by name, `q` quits.

Flags shared by `run` and `top`: `--pid`, `--comm` (name prefix), `--cgroup` (cgroup v2 path), `--syscalls read,write,...` (in-kernel allowlist), `--no-tcp`, `--no-syscalls` (not both), `--max-entries`, `--max-series` (default 5000), `--per-pid`, `--interval`. `run` also takes `--listen` (default `:9090`). `top` takes `--log-file` (logs are discarded while the TUI runs unless set).

`top` computes P50/P99/MAX-BUCKET over the last 60 seconds; rates are per refresh interval.

## Metrics

Labels are `comm` only by default; `--per-pid` adds `pid`. Histograms use fixed buckets derived from the in-kernel log2 buckets, with an exact `_sum`.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `latscope_syscall_latency_seconds` | histogram | `comm`, `syscall` | Syscall latency per process and syscall |
| `latscope_tcp_connect_latency_seconds` | histogram | `comm` | TCP `connect()` latency per process |
| `latscope_tcp_rtt_seconds` | histogram | `comm` | TCP smoothed round-trip time samples per process |
| `latscope_tcp_retransmits_total` | counter | `comm` | TCP retransmitted segments per process |
| `latscope_tcp_connect_failures_total` | counter | `comm` | Failed TCP `connect()` attempts per process |
| `latscope_events_dropped_total` | counter | `map` | Events dropped because a BPF map was full |

Cardinality is capped (`--max-series`, default 5000); beyond it, series fold into `comm="[other]"`. Series of exited processes are removed with `--per-pid`; without it, a `comm` idle for 10 minutes is dropped and restarts from zero (a counter reset) if it comes back. TCP activity that latscope cannot attribute to a process (for example sockets opened before it started) is reported as `comm="[unattributed]"` when no filter is set.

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

More detail in [docs/design.md](docs/design.md).

## How it works

Syscall latency is a timestamp on `sys_enter` and a log2-bucketed delta on `sys_exit`, in per-CPU maps so there are no atomics on the hot path. TCP is harder: retransmits, RTT updates and the handshake completing run in softirq, where `current` is whatever task happened to be interrupted, so attributing by `current` blames the wrong process. latscope instead records the owning process of each socket only in process context (the `connect()` call, or `inet_csk_accept` on the server side), keys everything else by `struct sock *`, and applies the pid/comm/cgroup filters at that registration point.

## Overhead

Measured, not hand-waved. The tables below are medians of 5 interleaved trials, copied from [docs/benchmarks.md](docs/benchmarks.md) (kernel 6.12.76-linuxkit, aarch64, 4 cores). They were measured inside Docker Desktop's LinuxKit VM on Apple Silicon, so absolute values are affected by virtualization; treat the relative overhead as indicative, not bare-metal. Modes: **attached** traces every process; **filtered-out** runs `--pid 1`, so every benchmark syscall takes the in-kernel early-exit path.

`getppid` x 10,000,000, pinned to CPU 0. This is a synthetic worst case: the syscall does no work beyond entering and leaving the kernel, so any per-syscall probe cost shows at full relative size. Real workloads dilute it.

| Mode | ns/op (median) | Overhead vs baseline |
|---|---|---|
| baseline | 146.51 | - |
| attached | 279.08 | +132.6 ns (+90.5%) |
| filtered-out | 187.16 | +40.7 ns (+27.7%) |

`redis-benchmark -n 200000 -t get,set` (server on CPU 1, client on CPU 2; latscope unpinned on a 4 vCPU VM, so it can contend with both):

| Mode | SET ops/s | GET ops/s | SET vs baseline | GET vs baseline |
|---|---|---|---|---|
| baseline | 267379.66 | 278551.53 | - | - |
| attached | 195886.38 | 206398.36 | -26.7% | -25.9% |
| filtered-out | 242718.45 | 246305.42 | -9.2% | -11.6% |

latscope process CPU (user+sys, from schedstat) while tracing redis: 0.284% of one core attached, 0.036% filtered-out. The in-kernel probe cost is charged to the traced processes and shows up in the tables above. Reproduce with `make bench`.

## Testing

- Unit tests (pure Go, run on macOS and Linux): collector delta logic, per-CPU summing, bucket mapping, cardinality guard, syscall name table, filter encoding. `go test ./...`
- Integration tests (`-tags integration`, need root on Linux): load the real programs, run known workloads (nanosleep loops, TCP connects to closed ports, accept-side attribution, and retransmits under `tc netem` where `sch_netem` is available) and assert histograms have the expected magnitudes. `make itest` runs them in a privileged dev container.
- `make smoke` brings up the compose demo and checks that metrics flow end to end.
- CI (`.github/workflows/ci.yml`): vet and race tests on Linux and macOS, a check that the committed bpf2go output (including the `.o`) matches a regeneration with pinned clang 14, integration tests on `ubuntu-latest`, and linux/amd64 + linux/arm64 cross-builds.

## Memory footprint

The histogram maps are preallocated per-CPU hash maps, so their kernel memory is fixed at load time and scales with the number of possible CPUs:

```
approx (sys_hist entries + 2 x tcp hist entries) x 528 B x possible CPUs, plus small maps
```

`sys_hist` has `--max-entries` entries (default 10240); `tcp_connect_hist` and `tcp_rtt_hist` have `max(1024, --max-entries/4)` (default 2560 each). At defaults that is (10240 + 2 x 2560) x 528 B = about 7.7 MiB per CPU: about 62 MiB on 8 CPUs and about 495 MiB on 64 CPUs. The other maps (in-flight syscalls, socket owners, counters) add a few MiB. Lower `--max-entries` on large machines. A disabled feature (`--no-syscalls` or `--no-tcp`) shrinks its maps to a single entry.

## Kernel support

Needs BTF (`/sys/kernel/btf/vmlinux`). Core features (syscalls, client-side connect latency, retransmits) need amd64 >= 5.8 or arm64 >= 6.0. RTT and accept-side attribution use fentry/fexit plus `bpf_get_func_ret`, which need amd64 >= 5.17 or arm64 >= 6.0; on older kernels they are disabled with a warning. These are documented goals, not a tested matrix. `--cgroup` needs cgroup v2. Actually verified: Docker Desktop's LinuxKit VM (kernel 6.12, arm64). CI targets `ubuntu-latest` (amd64) but has not been run yet; a multi-kernel matrix is on the roadmap.

## Security

- The agent runs as root (or with `CAP_BPF` + `CAP_PERFMON`) and can see the names of all processes on the host.
- `--listen` defaults to `:9090` on all interfaces, following Prometheus exporter convention. Because metrics expose process names, prefer `--listen 127.0.0.1:9090` or restrict access with a network policy.
- The compose demo binds every published port to 127.0.0.1, and its Grafana allows anonymous Viewer access. That is for local use only; do not expose the stack to a network.
- Process names are sanitized (invalid UTF-8 and non-printable characters replaced) before export or display.

## Roadmap

- Disk / block I/O latency
- Kubernetes DaemonSet packaging
- Multi-kernel CI matrix (VM-based)
- Selective syscall tracing (per-syscall tracepoints instead of `raw_syscalls`) to cut overhead

## License

MIT, see [LICENSE](LICENSE).
