#!/bin/sh
# onerows.sh <cli> <work> <port>
# One real npm project (<work>/seed, ../hapi.py on <port>), per mode: the scan, `npm ci`, `vex`,
# `list`, `apply --check`, a rescan and `rollback`, once as started (ctl), once with the CLI
# under `taskset -c 0` (one), once more with HOGS busy loops on that CPU (slow; default 8).
# Each CLI step has STEP_TIMEOUT seconds (default 600). Prints the exit codes per (mode, kind),
# PANIC where stderr holds a panic. From winrows/winrows.sh.
L="$1"; W="$2"; PORT="$3"; HOGS="${HOGS:-8}"; LIMIT="${STEP_TIMEOUT:-600}"
FLAGS="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
ENVS="SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost"
ctl() { P="$1"; shift; (cd "$P" && env $ENVS timeout -s KILL "$LIMIT" "$L" "$@" $FLAGS); }
one() { P="$1"; shift; (cd "$P" && env $ENVS timeout -s KILL "$LIMIT" taskset -c 0 "$L" "$@" $FLAGS); }
slow() { P="$1"; shift; pids=""; i=0
  while [ "$i" -lt "$HOGS" ]; do taskset -c 0 sh -c 'while :; do :; done' & pids="$pids $!"; i=$((i+1)); done
  (cd "$P" && env $ENVS timeout -s KILL "$LIMIT" taskset -c 0 "$L" "$@" $FLAGS); c=$?
  kill $pids 2>/dev/null; wait $pids 2>/dev/null; return $c; }
MODES="${MODES:-hosted vendored agent}"
for mode in $MODES; do
  for kind in ${KINDS:-ctl one slow}; do
      D="$W/$mode/$kind"; rm -rf "$D"; mkdir -p "$W/$mode" "$W/logs"; cp -r "$W/seed" "$D"
      (cd "$D" && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init)
      line=""
      run() { label="$1"; shift; "$kind" "$D" "$@" >"$W/logs/$mode-$kind-$label.out" 2>"$W/logs/$mode-$kind-$label.err"; c=$?
              line="$line $label=$c$(grep -q 'panicked\|overflowed its stack' "$W/logs/$mode-$kind-$label.err" && echo PANIC)"; }
      run scan scan --mode "$mode" --yes
      rm -rf "$W/snap/$mode-$kind"; mkdir -p "$W/snap/$mode-$kind"; (cd "$D" && tar cf - --exclude=./node_modules --exclude=./.git . ) | (cd "$W/snap/$mode-$kind" && tar xf -)
      if [ "$mode" != agent ]; then (cd "$D" && npm ci --silent >"$W/logs/$mode-$kind-ci.out" 2>&1); line="$line ci=$?"; fi
      line="$line patched=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null)"
      run vex vex --product pkg:npm/demo@1.0.0
      run list list
      run check apply --check
      run rescan scan --mode "$mode" --yes
      run rollback rollback --yes
      line="$line after_undo=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null) status=$(cd "$D" && git status --short | wc -l)"
      printf '%-9s %-4s:%s\n' "$mode" "$kind" "$line"
  done
done
