#!/bin/sh
# slowrows.sh <cli> <work> <port> <shim-dir> <shim-log> <label>
# One real npm project (<work>/seed, ../hapi.py on <port>), per mode: the scan, `npm ci` (the
# real npm, not the shim), `vex`, `list`, `apply --check`, a rescan and `rollback`, with
# <shim-dir> (mkshims.sh) first on socket-patch's PATH. Run once with the 0-second shims (the
# control) and once with the slow ones; diff the two outputs. Per step: the exit code, PANIC
# where stderr holds a panic, the seconds it took, and the tools socket-patch started.
L="$1"; W="$2"; PORT="$3"; SHIM="$4"; LOG="$5"; K="$6"
FLAGS="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
ENVS="SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost"
MODES="${MODES:-hosted vendored agent}"; : > "$LOG"
for mode in $MODES; do
      D="$W/$mode/$K"; rm -rf "$D"; mkdir -p "$W/$mode" "$W/logs"; cp -r "$W/seed" "$D"
      (cd "$D" && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init)
      run() { label="$1"; shift; before=$(wc -l < "$LOG"); t0=$(date +%s)
              (cd "$D" && env $ENVS PATH="$SHIM:$PATH" timeout -s KILL 900 "$L" "$@" $FLAGS) >"$W/logs/$mode-$K-$label.out" 2>"$W/logs/$mode-$K-$label.err"; c=$?
              tools=$(tail -n +$((before+1)) "$LOG" | cut -d' ' -f1 | sort | uniq -c | awk '{printf "%s%sx%s", (NR>1?",":""), $2, $1}')
              printf '%-9s %-5s %-9s exit=%s%s %ss tools=[%s]\n' "$mode" "$K" "$label" "$c" "$(grep -q 'panicked\|overflowed its stack' "$W/logs/$mode-$K-$label.err" && echo PANIC)" "$(( $(date +%s) - t0 ))" "$tools"; }
      run scan scan --mode "$mode" --yes
      rm -rf "$W/snap/$mode-$K"; mkdir -p "$W/snap/$mode-$K"; (cd "$D" && tar cf - --exclude=./node_modules --exclude=./.git . ) | (cd "$W/snap/$mode-$K" && tar xf -)
      if [ "$mode" != agent ]; then (cd "$D" && npm ci --silent >"$W/logs/$mode-$K-ci.out" 2>&1); echo "$mode $K npm-ci exit=$? patched=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null)"; fi
      run vex vex --product pkg:npm/demo@1.0.0
      run list list
      run check apply --check
      run rescan scan --mode "$mode" --yes
      run rollback rollback --yes
      echo "$mode $K after_undo=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null) status=$(cd "$D" && git status --short | wc -l)"
done
