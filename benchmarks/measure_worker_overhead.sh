#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-active}"
PERIOD="${2:-5}"
if [ "$MODE" = "baseline" ]; then
  for t in $(seq 1 10); do
    /tmp/syscall_bench 200000
  done
  exit 0
fi

WINDOW=$(( 3 * PERIOD ))
if [ "$WINDOW" -lt 60 ]; then
  WINDOW=60
fi

PID="$(pgrep -x kintegrity-agen | head -n1 || true)"
if [ -z "$PID" ]; then
  PID="$(pgrep -f kintegrity-agent | head -n1)"
fi

read -r u1 s1 < <(awk '{print $14, $15}' "/proc/$PID/stat")
n1="$(sudo awk '/eth0:/{gsub(/.*:/,""); print $1+$9}' "/proc/$PID/net/dev")"
t1="$(date +%s%N)"
sleep "$WINDOW"
t2="$(date +%s%N)"
read -r u2 s2 < <(awk '{print $14, $15}' "/proc/$PID/stat")
n2="$(sudo awk '/eth0:/{gsub(/.*:/,""); print $1+$9}' "/proc/$PID/net/dev")"
rss_kb="$(awk '/VmRSS:/{print $2}' "/proc/$PID/status")"
CLK_TCK="$(getconf CLK_TCK 2>/dev/null || echo 100)"

awk -v u1="$u1" -v s1="$s1" -v u2="$u2" -v s2="$s2" -v n1="$n1" -v n2="$n2" -v t1="$t1" -v t2="$t2" -v rss="$rss_kb" -v hz="$CLK_TCK" 'BEGIN {
  dt = (t2 - t1) / 1e9;
  cpu = ((u2 + s2 - u1 - s1) / (dt * hz)) * 100.0;
  ram = rss / 1024.0;
  kbps = ((n2 - n1) * 8.0) / (dt * 1000.0);
  printf "%.2f,%.2f,%.2f\n", cpu, ram, kbps;
}'

for t in $(seq 1 10); do
  /tmp/syscall_bench 200000
done
