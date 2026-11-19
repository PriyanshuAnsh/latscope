# latscope overhead benchmarks

| | |
|---|---|
| Kernel | 6.12.76-linuxkit |
| CPU | unknown (aarch64, 4 cores) |
| Arch | aarch64 (4 cores) |
| Date | 2026-11-19 |
| Trials | 5 per mode, interleaved (rotating order); median reported with min - max |

> These numbers were measured inside Docker Desktop's LinuxKit VM (on Apple Silicon when the arch is aarch64), so absolute values are affected by virtualization. Treat the relative overhead as indicative, not as bare-metal results.

Modes: **baseline** runs without latscope. **attached** runs
`latscope run --listen 127.0.0.1:19090` and traces every process.
**filtered-out** runs `latscope run --pid 1`, so every syscall of the
benchmark hits the in-kernel early-exit path.

## Syscall microbenchmark (getppid x 10,000,000, pinned to CPU 0)

getppid in a tight loop is a synthetic worst case: it does no work beyond
entering and leaving the kernel, so any per-syscall probe cost shows up at
full relative size. Real workloads dilute it.

| Mode | ns/op (median) | min - max | Overhead vs baseline |
|---|---|---|---|
| baseline | 146.51 | 144.54 - 157.26 | - |
| attached | 279.08 | 278.25 - 299.55 | +132.6 ns (+90.5%) |
| filtered-out | 187.16 | 185.41 - 188.81 | +40.7 ns (+27.7%) |

The filtered-out cost (the difference between filtered-out and baseline) is
mostly tracepoint dispatch plus the early-exit pid check, which still run on
every syscall even when the process is not traced.

## Redis (redis-benchmark -n 200000 -t get,set; server on CPU 1, client on CPU 2)

latscope itself is not pinned. The VM has only 4 vCPUs, so latscope can
contend with redis and the client for CPU, which may inflate the redis overhead.

| Mode | SET ops/s (median) | SET min - max | GET ops/s (median) | GET min - max | SET vs baseline | GET vs baseline |
|---|---|---|---|---|---|---|
| baseline | 267379.66 | 249376.56 - 271002.72 | 278551.53 | 260756.19 - 279329.59 | - | - |
| attached | 195886.38 | 165425.97 - 214362.27 | 206398.36 | 196850.39 - 210084.03 | -26.7% | -25.9% |
| filtered-out | 242718.45 | 211416.50 - 250941.03 | 246305.42 | 222965.44 - 252844.50 | -9.2% | -11.6% |

## latscope process CPU (user+sys, from schedstat)

| Mode | latscope CPU (% of one core) |
|---|---|
| baseline | n/a (not running) |
| attached | 0.284% |
| filtered-out | 0.036% |

This column is the on-CPU time of the latscope process itself (sum of
`/proc/<pid>/task/*/schedstat`, nanosecond resolution) during one dedicated
long redis-benchmark run per mode (3,000,000 requests per test, roughly 25 s),
divided by its wall time. A long window is used because latscope only wakes to
poll its maps every 5 s, so the short per-trial windows would see 0 or 1 poll. It excludes the
in-kernel probe cost: that is charged to the traced processes and shows up in
the ns/op and ops/s overhead above, not here.

Overhead is (mode - baseline) / baseline of the medians; for ops/s a negative
number means slower.
