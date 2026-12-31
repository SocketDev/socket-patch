#!/bin/sh
# winrows.sh <linux cli> <windows exe> <work> <port> <wineprefix>
# One real npm project (<work>/seed, ../hapi.py on <port>), per mode; the scan by one build
# (lin: main's Linux binary; win: main's x86_64-pc-windows-gnu binary under Wine 9), every
# later step by the other or the same build. Prints the exit codes per (mode, writer, reader),
# PANIC where stderr holds a panic, and keeps a copy of what each writer's scan left.
L="$1"; X="$2"; W="$3"; PORT="$4"; WP="$5"
FLAGS="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
ENVS="SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost"
lin() { P="$1"; shift; (cd "$P" && env $ENVS "$L" "$@" $FLAGS); }
win() { P="$1"; shift; (cd "$P" && env -i HOME=/root LC_ALL=C.UTF-8 PATH=/usr/lib/wine:/usr/bin:/bin WINEPREFIX="$WP" WINEDEBUG=-all $ENVS /usr/lib/wine/wine64 "$X" "$@" $FLAGS); }
MODES="${MODES:-hosted vendored agent}"
for mode in $MODES; do
  for writer in lin win; do
    for reader in lin win; do
      D="$W/$mode/$writer-$reader"; rm -rf "$D"; mkdir -p "$W/$mode" "$W/logs"; cp -r "$W/seed" "$D"
      (cd "$D" && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init)
      line=""
      run() { who="$1"; label="$2"; shift 2; "$who" "$D" "$@" >"$W/logs/$mode-$writer-$reader-$label.out" 2>"$W/logs/$mode-$writer-$reader-$label.err"; c=$?
              line="$line $label=$c$(grep -q 'panicked\|overflowed its stack' "$W/logs/$mode-$writer-$reader-$label.err" && echo PANIC)"; }
      run "$writer" scan scan --mode "$mode" --yes
      if [ "$reader" = lin ]; then rm -rf "$W/snap/$mode-$writer"; mkdir -p "$W/snap/$mode-$writer"; (cd "$D" && tar cf - --exclude=./node_modules --exclude=./.git . ) | (cd "$W/snap/$mode-$writer" && tar xf -); fi
      if [ "$mode" != agent ]; then (cd "$D" && npm ci --silent >"$W/logs/$mode-$writer-$reader-ci.out" 2>&1); line="$line ci=$?"; fi
      line="$line patched=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null)"
      run "$reader" vex vex --product pkg:npm/demo@1.0.0
      run "$reader" list list
      run "$reader" check apply --check
      run "$reader" rescan scan --mode "$mode" --yes
      run "$reader" rollback rollback --yes
      line="$line after_undo=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null) status=$(cd "$D" && git status --short | wc -l)"
      printf '%-9s %s scans, %s reads:%s\n' "$mode" "$writer" "$reader" "$line"
    done
  done
done
