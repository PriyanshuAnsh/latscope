#!/usr/bin/env bash
# End-to-end smoke test for the compose demo: brings the stack up, waits for
# Prometheus to scrape latscope, asserts on real metrics, and tears down.
set -euo pipefail

cd "$(dirname "$0")"
# Never pick up a compose file from a parent directory.
export COMPOSE_FILE=docker-compose.yml
PROM=${PROM:-http://127.0.0.1:9091}
TIMEOUT=${TIMEOUT:-90}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- latscope logs ---" >&2
    docker compose logs --tail=40 latscope >&2 || true
  fi
  docker compose down -v >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

# Number of series returned by an instant query whose value is > 0.
count_series() {
  { curl -fsS --get --data-urlencode "query=$1 > 0" "$PROM/api/v1/query" 2>/dev/null || true; } |
    { grep -o '"metric"' || true; } | wc -l | tr -d ' '
}

wait_for() { # description query
  local deadline=$((SECONDS + TIMEOUT)) n=0
  while [ "$SECONDS" -lt "$deadline" ]; do
    n=$(count_series "$2")
    if [ "${n:-0}" -gt 0 ]; then
      echo "PASS: $1 ($n series)"
      return 0
    fi
    sleep 2
  done
  echo "FAIL: $1 (no series for: $2)" >&2
  return 1
}

docker compose up -d --build

wait_for "syscall latency for slowdisk (dd)" 'latscope_syscall_latency_seconds_count{comm=~"dd"}'

if docker compose logs latscope 2>&1 | grep -q 'fentry unavailable'; then
  echo "WARN: fentry unavailable, skipping TCP RTT assertion" >&2
elif docker compose logs flakynet 2>&1 | grep -q 'netem unavailable'; then
  echo "WARN: netem unavailable; RTT still asserted (does not require fault injection)" >&2
  wait_for "tcp rtt for flakynet" 'latscope_tcp_rtt_seconds_count{comm=~"curl|httpd|nginx|busybox"}'
else
  wait_for "tcp rtt for flakynet" 'latscope_tcp_rtt_seconds_count{comm=~"curl|httpd|nginx|busybox"}'
fi
echo "smoke OK"
