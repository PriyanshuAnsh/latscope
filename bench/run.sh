#!/usr/bin/env bash
# Overhead benchmark. Runs inside the dev container as root (see `make bench`).
# Markdown report goes to stdout; progress goes to stderr.
set -euo pipefail

TRIALS=${TRIALS:-5}
BIN=${BIN:-/tmp/bench/latscope}
GETPPID=${GETPPID:-/tmp/bench/getppid}
NCPU=$(nproc)
CLK_TCK=$(getconf CLK_TCK)
OTHER_PID=1
WORK=$(mktemp -d)
LS_PID=""
REDIS_PID=""

log() { echo "[bench] $*" >&2; }
cleanup() {
  stop_latscope
  [ -n "$REDIS_PID" ] && kill "$REDIS_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

pin() { # pin <cpu> cmd... : pin to a CPU when taskset exists and the CPU is present
  local cpu=$1; shift
  if command -v taskset >/dev/null && [ "$cpu" -lt "$NCPU" ]; then taskset -c "$cpu" "$@"; else "$@"; fi
}

median() { sort -g | awk '{a[NR]=$1} END{ if (NR%2) print a[(NR+1)/2]; else printf "%.2f\n", (a[NR/2]+a[NR/2+1])/2 }'; }

start_latscope() { # start_latscope <port> [extra args...]
  local port=$1; shift
  "$BIN" run --listen "127.0.0.1:$port" "$@" >"$WORK/latscope.log" 2>&1 &
  LS_PID=$!
  for _ in $(seq 1 100); do
    curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && return 0
    kill -0 "$LS_PID" 2>/dev/null || { cat "$WORK/latscope.log" >&2; echo "latscope died" >&2; exit 1; }
    sleep 0.1
  done
  echo "latscope not ready" >&2; exit 1
}

stop_latscope() {
  if [ -n "$LS_PID" ]; then
    kill -INT "$LS_PID" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$LS_PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$LS_PID" 2>/dev/null || true
    wait "$LS_PID" 2>/dev/null || true
    LS_PID=""
  fi
}

cpu_ticks() { awk '{print $14+$15}' "/proc/$1/stat"; }

# mode_setup <mode>: starts latscope for the mode, if any.
mode_setup() {
  case $1 in
    baseline) ;;
    attached) start_latscope 19090 ;;
    filtered-out) start_latscope 19091 --pid "$OTHER_PID" ;;
  esac
}
MODES="baseline attached filtered-out"

bench_getppid() { # prints ns/op median for mode
  local mode=$1 out=""
  mode_setup "$mode"
  for t in $(seq 1 "$TRIALS"); do
    v=$(pin 0 "$GETPPID" 10000000)
    log "getppid $mode trial $t: $v ns/op"
    out+="$v"$'\n'
  done
  stop_latscope
  printf '%s' "$out" | median
}

# bench_redis <mode>: prints "<set ops/s> <get ops/s> <latscope cpu%>" medians.
bench_redis() {
  local mode=$1 sets="" gets="" t0=0 t1=0 w0 w1 tt=0 tw=0 c=0
  mode_setup "$mode"
  for t in $(seq 1 "$TRIALS"); do
    [ -n "$LS_PID" ] && t0=$(cpu_ticks "$LS_PID")
    w0=$(date +%s.%N)
    pin 2 redis-benchmark -q -n 200000 -t get,set --csv -p 16379 >"$WORK/rb.csv" 2>"$WORK/rb.err" || { cat "$WORK/rb.err" >&2; exit 1; }
    w1=$(date +%s.%N)
    s=$(awk -F'","' '/"SET"/{gsub(/"/,"",$2); print $2}' "$WORK/rb.csv")
    g=$(awk -F'","' '/"GET"/{gsub(/"/,"",$2); print $2}' "$WORK/rb.csv")
    if [ -n "$LS_PID" ]; then
      t1=$(cpu_ticks "$LS_PID")
      tt=$((tt + t1 - t0))
      tw=$(awk -v a="$tw" -v w0="$w0" -v w1="$w1" 'BEGIN{print a+(w1-w0)}')
    fi
    log "redis $mode trial $t: set=$s get=$g latscope_ticks=$((t1 - t0))"
    sets+="$s"$'\n'; gets+="$g"$'\n'
  done
  stop_latscope
  # CPU is summed over all trials: /proc ticks are 10 ms, a single ~1 s run is too coarse.
  c=$(awk -v t="$tt" -v w="$tw" -v hz="$CLK_TCK" 'BEGIN{ if (w>0) printf "%.2f", t/hz/w*100; else print "0.00" }')
  echo "$(printf '%s' "$sets" | median) $(printf '%s' "$gets" | median) $c"
}

pct() { awk -v v="$1" -v b="$2" 'BEGIN{printf "%+.1f%%", (v-b)/b*100}'; }

# --- environment -----------------------------------------------------------
KERNEL=$(uname -r)
ARCH=$(uname -m)
MODEL=$(awk -F': *' '/^model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null || true)
case "$MODEL" in ""|"-") MODEL=$(lscpu 2>/dev/null | awk -F': *' '/^Model name/{print $2; exit}' || true);; esac
case "$MODEL" in ""|"-") MODEL="";; esac
[ -z "$MODEL" ] && MODEL="unknown ($ARCH, $NCPU cores)"
DATE=$(date -u +%Y-%m-%d)

# --- run -------------------------------------------------------------------
log "starting redis-server"
pin 1 redis-server --port 16379 --save "" --appendonly no --daemonize no >"$WORK/redis.log" 2>&1 &
REDIS_PID=$!
for _ in $(seq 1 50); do redis-cli -p 16379 ping >/dev/null 2>&1 && break; sleep 0.1; done

declare -A GP RS RG RC
for m in $MODES; do
  log "getppid: $m"
  GP[$m]=$(bench_getppid "$m")
done
for m in $MODES; do
  log "redis: $m"
  read -r RS[$m] RG[$m] RC[$m] <<<"$(bench_redis "$m")"
done

# --- report ----------------------------------------------------------------
cat <<MD
# latscope overhead benchmarks

| | |
|---|---|
| Kernel | $KERNEL |
| CPU | $MODEL |
| Arch | $ARCH ($NCPU cores) |
| Date | $DATE |
| Trials | $TRIALS per mode, median reported |

> These numbers were measured inside Docker Desktop's LinuxKit VM on Apple
> Silicon, so absolute values are affected by virtualization. Treat the relative
> overhead as indicative, not as bare-metal results.

Modes: **baseline** runs without latscope. **attached** runs
\`latscope run --listen 127.0.0.1:19090\` and traces every process.
**filtered-out** runs \`latscope run --pid $OTHER_PID\`, so every syscall of the
benchmark hits the in-kernel early-exit path.

## Syscall microbenchmark (getppid x 10,000,000, pinned to CPU 0)

| Mode | ns/op | Overhead vs baseline |
|---|---|---|
MD
for m in $MODES; do
  if [ "$m" = baseline ]; then d="-"; else d="+$(awk -v a="${GP[$m]}" -v b="${GP[baseline]}" 'BEGIN{printf "%.1f", a-b}') ns ($(pct "${GP[$m]}" "${GP[baseline]}"))"; fi
  echo "| $m | ${GP[$m]} | $d |"
done
cat <<MD

## Redis (redis-benchmark -n 200000 -t get,set; server on CPU 1, client on CPU 2)

| Mode | SET ops/s | GET ops/s | SET vs baseline | GET vs baseline | latscope CPU (% of one core) |
|---|---|---|---|---|---|
MD
for m in $MODES; do
  if [ "$m" = baseline ]; then ds="-"; dg="-"; cp="n/a (not running)"; else ds=$(pct "${RS[$m]}" "${RS[baseline]}"); dg=$(pct "${RG[$m]}" "${RG[baseline]}"); cp="${RC[$m]}%"; fi
  echo "| $m | ${RS[$m]} | ${RG[$m]} | $ds | $dg | $cp |"
done
cat <<MD

Overhead is (mode - baseline) / baseline of the median; for ops/s a negative
number means slower. latscope CPU is utime+stime of the latscope process
summed over all trials' redis-benchmark runs, divided by their summed wall time
(\`/proc\` ticks are 10 ms, so a single ~1 s run is too coarse to report alone).
MD
