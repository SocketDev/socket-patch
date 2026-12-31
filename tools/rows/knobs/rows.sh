#!/bin/bash
# usage: rows.sh <serve.log of `socket-patch-bench serve <pm>/hosted`> <out dir> [extra scan args]
# Runs the printed scan command as a dry run under each value of SOCKET_API_CONCURRENCY and
# SOCKET_WALK_THREADS and compares stdout and the exit with the control's (no variable set).
log=$1; out=$2; shift 2; mkdir -p "$out"
cmd=$(grep '^env -i ' "$log")
run() { # label, VAR=value or -
  local label=$1 var=$2 c="$cmd"
  [ "$var" != - ] && c="${c/env -i /env -i $var }"
  local t0=$(date +%s.%N)
  timeout 120 bash -c "$c --dry-run $EXTRA" > "$out/$label.out" 2> "$out/$label.err"; local rc=$?
  local t1=$(date +%s.%N)
  local same=control
  [ "$label" != control ] && { cmp -s "$out/control.out" "$out/$label.out" && same=equal || same=DIFFERENT; }
  printf '%-34s exit %-3s %5.1fs  stdout %s  stderr %s lines\n' "$label" "$rc" "$(echo "$t1 - $t0" | bc)" "$same" "$(wc -l < "$out/$label.err")"
}
EXTRA="$*"
run control -
for v in 0 1 2 32 33 999999999999999999999 -1 abc '' ' 4 ' 1.5 0x10 +3; do run "api=$(printf %q "$v")" "SOCKET_API_CONCURRENCY=$(printf %q "$v")"; done
for v in 0 1 2 64 100000 -1 abc '' ' 4 ' +3; do run "walk=$(printf %q "$v")" "SOCKET_WALK_THREADS=$(printf %q "$v")"; done
