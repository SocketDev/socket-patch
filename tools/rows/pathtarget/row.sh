#!/bin/bash
# usage: row.sh <cli> <patched snapshot dir> <label> [RUNDIR=<dir relative to the copy>] -- <args...>
# Copies the snapshot, runs the CLI in the copy (or in RUNDIR below it) and prints
# the exit code, both streams and what is left: which copies hold "patched", the records.
cli=$1; snap=$2; label=$3; shift 3
rundir=.
if [[ "$1" == RUNDIR=* ]]; then rundir=${1#RUNDIR=}; shift; fi
[ "$1" = "--" ] && shift
work=$(dirname "$snap")/run.$label; rm -rf "$work"; cp -a "$snap" "$work"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
echo "### $label: (in $rundir) socket-patch $*"
( cd "$work/$rundir" && "$cli" "$@" >"$work/.out" 2>"$work/.err" ); code=$?
echo "exit $code"
sed 's/^/  out| /' "$work/.out" | cut -c1-600
sed 's/^/  err| /' "$work/.err" | cut -c1-600
( cd "$work" && for f in $(find . -path ./.socket -prune -o -name index.js -path '*left-pad*' -print | sort); do
    printf '  %-48s %s\n' "$f" "$(grep -q patched "$f" && echo PATCHED || echo upstream)"; done
  python3 - <<'PY'
import json,os
p=".socket/manifest.json"
print("  records:", sorted(json.load(open(p))["patches"]) if os.path.exists(p) else "no manifest")
print("  blobs:", len(os.listdir(".socket/blobs")) if os.path.isdir(".socket/blobs") else 0)
PY
)
