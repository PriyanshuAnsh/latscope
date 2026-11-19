# latscope overhead benchmarks

| | |
|---|---|
| Kernel | 6.12.76-linuxkit |
| CPU | unknown (aarch64, 4 cores) |
| Arch | aarch64 (4 cores) |
| Date | 2026-11-19 |
| Trials | 5 per mode, median reported |

> These numbers were measured inside Docker Desktop's LinuxKit VM on Apple
> Silicon, so absolute values are affected by virtualization. Treat the relative
> overhead as indicative, not as bare-metal results.

Modes: **baseline** runs without latscope. **attached** runs
`latscope run --listen 127.0.0.1:19090` and traces every process.
**filtered-out** runs `latscope run --pid 1`, so every syscall of the
benchmark hits the in-kernel early-exit path.

## Syscall microbenchmark (getppid x 10,000,000, pinned to CPU 0)

| Mode | ns/op | Overhead vs baseline |
|---|---|---|
| baseline | 144.65 | - |
| attached | 278.19 | +133.5 ns (+92.3%) |
| filtered-out | 186.27 | +41.6 ns (+28.8%) |

## Redis (redis-benchmark -n 200000 -t get,set; server on CPU 1, client on CPU 2)

| Mode | SET ops/s | GET ops/s | SET vs baseline | GET vs baseline | latscope CPU (% of one core) |
|---|---|---|---|---|---|
| baseline | 272479.56 | 275862.06 | - | - | n/a (not running) |
| attached | 208333.34 | 210084.03 | -23.5% | -23.8% | 0.10% |
| filtered-out | 249376.56 | 247524.75 | -8.5% | -10.3% | 0.12% |

Overhead is (mode - baseline) / baseline of the median; for ops/s a negative
number means slower. latscope CPU is utime+stime of the latscope process
summed over all trials' redis-benchmark runs, divided by their summed wall time
(`/proc` ticks are 10 ms, so a single ~1 s run is too coarse to report alone).
