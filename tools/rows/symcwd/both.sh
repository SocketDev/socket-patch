#!/bin/sh
# usage: both.sh <work> <mode> [sub]   (SP=<cli>, API="--api-url ... --patch-server-url ...")
# <work>/repo is a git checkout that holds the project at repo/<sub>
# (default app). Scans a copy of the tree once per spelling of --cwd,
# the real path and a symlink to the project, and prints the exit code,
# the status, every error code with its message, and the files the scan
# changed. The two copies stay as <work>.real and <work>.link.
W=$1; MODE=$2; SUB=${3:-app}
for sp in real link; do
  mkdir -p "$W.$sp"; cp -a "$W/repo" "$W.$sp/repo"; ln -s "$W.$sp/repo/$SUB" "$W.$sp/link"
  case $sp in real) CWD="$W.$sp/repo/$SUB";; link) CWD="$W.$sp/link";; esac
  out=$(SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$SP" scan --mode "$MODE" --yes --json --cwd "$CWD" $API 2>/dev/null); rc=$?
  echo "== $MODE --cwd <$sp>: exit=$rc"
  printf '%s' "$out" | python3 -c '
import json,sys
try: d=json.load(sys.stdin)
except Exception as e: print("  (no json)", e); sys.exit()
print("  status=%s applied=%s" % (d.get("status"), d.get("summary",{}).get("applied")))
def walk(o):
    if isinstance(o, dict):
        code=o.get("errorCode") or o.get("code")
        if code: print("  code:", code, "|", str(o.get("message") or o.get("reason") or "")[:260])
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(d)'
  (cd "$W.$sp/repo" && git status --porcelain | sed 's/^/  changed: /')
done
