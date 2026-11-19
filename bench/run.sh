#!/usr/bin/env bash
# Overhead benchmark. Runs inside the dev container as root (see `make bench`).
# Markdown report goes to stdout; progress goes to stderr.
set -euo pipefail
shopt -s inherit_errexit

TRIALS=${TRIALS:-5}
BIN=${BIN:-/tmp/bench/latscope}
GETPPID=${GETPPID:-/tmp/bench/getppid}
NCPU=$(nproc)
OTHER_PID=1
WORK=$(mktemp -d)
LS_PID=""
REDIS_PID=""
MODES=(baseline attached filtered-out)

log() { echo "[bench] $*" >&2; }
die() { echo "[bench] ERROR: $*" >&2; exit 1; }

stop_latscope() {
  if [ -n "$LS_PID" ]; then
    kill -INT "$LS_PID" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$LS_PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$LS_PID" 2>/dev/null || true
    wait "$LS_PID" 2>/dev/null || true
    LS_PID=""
  fi
}
cleanup() {
  stop_latscope
  if [ -n "$REDIS_PID" ]; then kill "$REDIS_PID" 2>/dev/null || true; wait "$REDIS_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# pin <cpu> cmd...: run on one CPU when taskset exists (taskset execs, so PIDs are preserved).
pin() {
  local cpu=$1; shift
  if command -v taskset >/dev/null && [ "$cpu" -lt "$NCPU" ]; then taskset -c "$cpu" "$@"; else "$@"; fi
}

isnum() { [[ "${1:-}" =~ ^[0-9]+([.][0-9]+)?$ ]]; }
need_num() { isnum "$2" || die "$1: non-numeric value '$2'"; }

# stats <file>: prints "median min max" of the numbers in the file.
stats() {
  sort -g "$1" | awk '{a[NR]=$1} END{ m=(NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2; printf "%.2f %.2f %.2f\n", m, a[1], a[NR] }'
}

start_latscope() { # start_latscope <port> [extra args...]
  local port=$1; shift
  "$BIN" run --listen "127.0.0.1:$port" "$@" >"$WORK/latscope.log" 2>&1 &
  LS_PID=$!
  for _ in $(seq 1 100); do
    curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && return 0
    kill -0 "$LS_PID" 2>/dev/null || { cat "$WORK/latscope.log" >&2; LS_PID=""; die "latscope exited before becoming ready"; }
    sleep 0.1
  done
  die "latscope not ready"
}

# On-CPU nanoseconds of all threads of a process (schedstat field 1).
cpu_ns() {
  cat /proc/"$1"/task/*/schedstat | awk '{s+=$1} END{printf "%d\n", s}'
}
now_ns() { date +%s%N; }

mode_setup() {
  case $1 in
    baseline) ;;
    attached) start_latscope 19090 ;;
    filtered-out) start_latscope 19091 --pid "$OTHER_PID" ;;
  esac
}

# run_round <mode> <trial>: getppid then redis for one mode; results appended to files.
run_round() {
  local mode=$1 t=$2 v s g
  mode_setup "$mode"

  v=$(pin 0 "$GETPPID" 10000000) || die "getppid failed ($mode)"
  need_num "getppid $mode" "$v"
  echo "$v" >>"$WORK/gp.$mode"

  pin 2 redis-benchmark -q -n 200000 -t get,set --csv -p 16379 >"$WORK/rb.csv" 2>"$WORK/rb.err" \
    || { cat "$WORK/rb.err" >&2; die "redis-benchmark failed ($mode)"; }
  s=$(awk -F'","' '/"SET"/{gsub(/"/,"",$2); print $2}' "$WORK/rb.csv")
  g=$(awk -F'","' '/"GET"/{gsub(/"/,"",$2); print $2}' "$WORK/rb.csv")
  need_num "redis SET $mode" "$s"; need_num "redis GET $mode" "$g"
  echo "$s" >>"$WORK/set.$mode"; echo "$g" >>"$WORK/get.$mode"
  log "trial $t $mode: getppid=$v ns/op set=$s get=$g"
  stop_latscope
}

pct() { awk -v v="$1" -v b="$2" 'BEGIN{printf "%+.1f%%", (v-b)/b*100}'; }

# --- environment -----------------------------------------------------------
KERNEL=$(uname -r)
ARCH=$(uname -m)
MODEL=$(awk -F': *' '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null || true)
case "$MODEL" in ""|"-") MODEL=$(lscpu 2>/dev/null | awk -F': *' '/^Model name/{print $2; exit}' || true);; esac
case "$MODEL" in ""|"-") MODEL="unknown ($ARCH, $NCPU cores)";; esac
DATE=$(date -u +%Y-%m-%d)
case "$KERNEL" in
  *linuxkit*) HOSTNOTE="These numbers were measured inside Docker Desktop's LinuxKit VM (on Apple Silicon when the arch is aarch64), so absolute values are affected by virtualization. Treat the relative overhead as indicative, not as bare-metal results." ;;
  *) HOSTNOTE="Measured in a container on a $ARCH Linux host (kernel $KERNEL). Absolute numbers depend on this hardware." ;;
esac

# --- run -------------------------------------------------------------------
[ -x "$BIN" ] || die "latscope binary not found: $BIN"
log "starting redis-server"
# Not via pin(): backgrounding a function makes $! a wrapper subshell. taskset
# execs redis-server, so in both branches $! is the real redis PID.
if command -v taskset >/dev/null && [ 1 -lt "$NCPU" ]; then
  taskset -c 1 redis-server --port 16379 --save "" --appendonly no >"$WORK/redis.log" 2>&1 &
else
  redis-server --port 16379 --save "" --appendonly no >"$WORK/redis.log" 2>&1 &
fi
REDIS_PID=$!
ready=0
for _ in $(seq 1 50); do redis-cli -p 16379 ping >/dev/null 2>&1 && { ready=1; break; }; sleep 0.1; done
[ "$ready" = 1 ] || die "redis-server not ready"

# Interleave: each trial runs every mode once, rotating the starting mode so
# drift and noise are spread across modes instead of landing on the last one.
for t in $(seq 1 "$TRIALS"); do
  for i in 0 1 2; do
    run_round "${MODES[$(( (i + t - 1) % 3 ))]}" "$t"
  done
done

# CPU phase: latscope polls its maps every 5 s, so the short trial windows see 0
# or 1 poll. Measure each latscope mode over one long run (~25 s, several polls).
for m in attached filtered-out; do
  log "cpu phase: $m"
  mode_setup "$m"
  c0=$(cpu_ns "$LS_PID"); w0=$(now_ns)
  pin 2 redis-benchmark -q -n 3000000 -t get,set --csv -p 16379 >"$WORK/rb.csv" 2>"$WORK/rb.err" \
    || { cat "$WORK/rb.err" >&2; die "redis-benchmark failed (cpu phase $m)"; }
  c1=$(cpu_ns "$LS_PID"); w1=$(now_ns)
  echo "$((c1 - c0)) $((w1 - w0))" >"$WORK/cpu.$m"
  log "cpu phase $m: cpu_ns=$((c1 - c0)) wall_ns=$((w1 - w0))"
  stop_latscope
done

declare -A GP RS RG
fmt_stats() { # fmt_stats <file> -> sets M MIN MAX
  read -r M MIN MAX <<<"$(stats "$1")"
  need_num stats "$M"
}
for m in "${MODES[@]}"; do
  fmt_stats "$WORK/gp.$m"; GP[$m]="$M $MIN $MAX"
  fmt_stats "$WORK/set.$m"; RS[$m]="$M $MIN $MAX"
  fmt_stats "$WORK/get.$m"; RG[$m]="$M $MIN $MAX"
done
med() { echo "${1%% *}"; }
rng() { local a=($1); echo "${a[1]} - ${a[2]}"; }

# --- report ----------------------------------------------------------------
cat <<MD
# latscope overhead benchmarks

| | |
|---|---|
| Kernel | $KERNEL |
| CPU | $MODEL |
| Arch | $ARCH ($NCPU cores) |
| Date | $DATE |
| Trials | $TRIALS per mode, interleaved (rotating order); median reported with min - max |

> $HOSTNOTE

Modes: **baseline** runs without latscope. **attached** runs
\`latscope run --listen 127.0.0.1:19090\` and traces every process.
**filtered-out** runs \`latscope run --pid $OTHER_PID\`, so every syscall of the
benchmark hits the in-kernel early-exit path.

## Syscall microbenchmark (getppid x 10,000,000, pinned to CPU 0)

getppid in a tight loop is a synthetic worst case: it does no work beyond
entering and leaving the kernel, so any per-syscall probe cost shows up at
full relative size. Real workloads dilute it.

| Mode | ns/op (median) | min - max | Overhead vs baseline |
|---|---|---|---|
MD
for m in "${MODES[@]}"; do
  if [ "$m" = baseline ]; then d="-"; else d="+$(awk -v a="$(med "${GP[$m]}")" -v b="$(med "${GP[baseline]}")" 'BEGIN{printf "%.1f", a-b}') ns ($(pct "$(med "${GP[$m]}")" "$(med "${GP[baseline]}")"))"; fi
  echo "| $m | $(med "${GP[$m]}") | $(rng "${GP[$m]}") | $d |"
done
cat <<MD

The filtered-out cost (the difference between filtered-out and baseline) is
mostly tracepoint dispatch plus the early-exit pid check, which still run on
every syscall even when the process is not traced.

## Redis (redis-benchmark -n 200000 -t get,set; server on CPU 1, client on CPU 2)

latscope itself is not pinned. The VM has only $NCPU vCPUs, so latscope can
contend with redis and the client for CPU, which may inflate the redis overhead.

| Mode | SET ops/s (median) | SET min - max | GET ops/s (median) | GET min - max | SET vs baseline | GET vs baseline |
|---|---|---|---|---|---|---|
MD
for m in "${MODES[@]}"; do
  if [ "$m" = baseline ]; then ds="-"; dg="-"; else ds=$(pct "$(med "${RS[$m]}")" "$(med "${RS[baseline]}")"); dg=$(pct "$(med "${RG[$m]}")" "$(med "${RG[baseline]}")"); fi
  echo "| $m | $(med "${RS[$m]}") | $(rng "${RS[$m]}") | $(med "${RG[$m]}") | $(rng "${RG[$m]}") | $ds | $dg |"
done
cat <<MD

## latscope process CPU (user+sys, from schedstat)

| Mode | latscope CPU (% of one core) |
|---|---|
| baseline | n/a (not running) |
MD
for m in attached filtered-out; do
  c=$(awk '{n+=$1; w+=$2} END{printf "%.3f", n/w*100}' "$WORK/cpu.$m")
  need_num "cpu $m" "$c"
  echo "| $m | ${c}% |"
done
cat <<MD

This column is the on-CPU time of the latscope process itself (sum of
\`/proc/<pid>/task/*/schedstat\`, nanosecond resolution) during one dedicated
long redis-benchmark run per mode (3,000,000 requests per test, roughly 25 s),
divided by its wall time. A long window is used because latscope only wakes to
poll its maps every 5 s, so the short per-trial windows would see 0 or 1 poll. It excludes the
in-kernel probe cost: that is charged to the traced processes and shows up in
the ns/op and ops/s overhead above, not here.

Overhead is (mode - baseline) / baseline of the medians; for ops/s a negative
number means slower.
MD
