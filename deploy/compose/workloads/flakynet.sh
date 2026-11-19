#!/bin/sh
# HTTP server plus a curl client over a lossy, delayed network.
set -u
mkdir -p /www && echo ok > /www/index.html
# The client talks to the server over loopback, which bypasses eth0, so the
# same fault profile is applied to lo as well.
if tc qdisc add dev eth0 root netem delay 80ms 20ms loss 5% 2>/dev/null; then
  tc qdisc add dev lo root netem delay 80ms 20ms loss 5% 2>/dev/null || true
else
  echo "netem unavailable, running without fault injection"
fi
httpd -f -p 8080 -h /www &
sleep 1
while true; do
  curl -s -m 5 -o /dev/null http://127.0.0.1:8080/ || true
  sleep 0.5
done
