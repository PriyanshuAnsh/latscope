#!/bin/sh
# Synchronous 4k writes: every write is flushed (dsync), so the syscall
# latency histogram for comm "dd" shows real disk latency.
while true; do
  dd if=/dev/zero of=/data/f bs=4k count=2000 oflag=dsync 2>/dev/null
  sleep 1
done
