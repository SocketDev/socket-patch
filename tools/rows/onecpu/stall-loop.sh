#!/bin/bash
# stall-loop.sh <repo> <test executable> <n> <cpu | free>
# Runs one CLI test executable n times, each with 25 s, under `taskset -c <cpu>` or unpinned
# (`free`), and counts the runs that were killed. For the wiremock teardown stall of
# `scan_rollout_e2e` (entry 12-31 05Z): a pinned run either ends in about 3 s or never.
REPO=$1; EXE=$2; N=$3; CPU=$4
export NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
export CARGO_MANIFEST_DIR="$REPO/crates/socket-patch-cli"
cd "$REPO/crates/socket-patch-cli" || exit 2
ok=0; killed=0; failed=0
for i in $(seq 1 "$N"); do
  if [ "$CPU" = free ]; then timeout -s KILL 25 "$EXE" > /dev/null 2>&1; else timeout -s KILL 25 taskset -c "$CPU" "$EXE" > /dev/null 2>&1; fi
  c=$?
  if [ $c = 0 ]; then ok=$((ok+1)); elif [ $c = 137 ]; then killed=$((killed+1)); else failed=$((failed+1)); fi
done
echo "cpu $CPU: $N runs, $ok ok, $killed killed at 25 s, $failed failed"
