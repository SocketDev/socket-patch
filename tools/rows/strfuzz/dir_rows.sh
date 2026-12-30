#!/bin/sh
# dir_rows.sh <cli> <work> <port>: one npm project (left-pad@1.3.0, ../hapi.py on <port>) under
# an ASCII directory name and under non-ASCII ones; per mode: scan, the reinstall the mode asks
# for, vex, list, the undo. Prints one line per directory and mode: the exit codes, and PANIC.
CLI="$1"; W="$2"; PORT="$3"
sp() { P="$1"; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost \
  "$CLI" "$@" --cwd "$P" --api-url "http://127.0.0.1:$PORT" --api-token tok --org o \
  --patch-server-url "http://127.0.0.1:$PORT"; }
rm -rf "$W" && mkdir -p "$W/seed" && cd "$W/seed" && npm init -y >/dev/null && npm install --silent left-pad@1.3.0 || exit 1
for name in 'plain' 'проект' '日本語 プロジェクト' 'café-é😀' 'İstanbul'; do
  for mode in hosted vendored agent; do
    D="$W/$mode/$name"; mkdir -p "$W/$mode"; cp -r "$W/seed" "$D"; (cd "$D" && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init)
    line=""
    run() { label="$1"; shift; sp "$D" "$@" >"$W/out.txt" 2>"$W/err.txt"; c=$?; line="$line $label=$c$(grep -q panicked "$W/err.txt" && echo PANIC)"; }
    run scan scan --mode "$mode" --yes
    if [ "$mode" != agent ]; then (cd "$D" && npm ci --silent >/dev/null 2>&1); line="$line ci=$?"; fi
    run vex vex --product pkg:npm/demo@1.0.0
    run list list
    run check apply --check
    run rescan scan --mode "$mode" --yes
    run rollback rollback --yes
    line="$line patched_after_undo=$(grep -c 'socket-patched' "$D/node_modules/left-pad/index.js" 2>/dev/null) status=$(cd "$D" && git status --short | wc -l)"
    printf '%-10s %-22s%s\n' "$mode" "$name" "$line"
  done
done
