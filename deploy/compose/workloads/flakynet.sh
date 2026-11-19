#!/bin/sh
# HTTP server plus a curl client over a lossy, delayed network.
set -u
mkdir -p /www && echo ok > /www/index.html
# The client talks to the server over loopback, which bypasses eth0, so the
# same fault profile is applied to lo as well. Failures are logged with the
# tc error and the workload continues without (full) fault injection.
for dev in eth0 lo; do
  if err=$(tc qdisc add dev "$dev" root netem delay 80ms 20ms loss 5% 2>&1); then
    echo "netem enabled on $dev"
  else
    echo "netem unavailable on $dev: $err; running without fault injection on $dev"
  fi
done
httpd -f -p 8080 -h /www &
sleep 1
while true; do
  curl -s -m 5 -o /dev/null http://127.0.0.1:8080/ || true
  sleep 0.5
done
