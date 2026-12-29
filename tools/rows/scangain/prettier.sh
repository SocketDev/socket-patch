#!/bin/bash
# prettier.sh <new-work-dir> <cli>: does `prettier --check .` (a common CI gate) pass on a project
# after socket-patch wrote to it? A real npm project (left-pad 1.3.0, formatted by Prettier and
# passing the check), ../cap/hapi_agent.py as the patch service (HAPI=<another stand-in>). Rows: before; `scan --yes` in agent,
# hosted and vendored mode, each in its own copy; then `vex --output socket.vex.json`.
# Each row: the files Prettier flags, and whether the CLI wrote them.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-8821}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost CI=1
export npm_config_cache="$W/npmcache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
mkdir -p "$W/base" && cd "$W/base"
printf '{\n  "name": "app",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n' > package.json
printf 'node_modules\n' > .gitignore
npm install > "$W/npm.log" 2>&1 || { echo "npm install failed"; tail -3 "$W/npm.log"; exit 1; }
git init -q . && git add -A && git -c user.name=row -c user.email=row@example.com commit -qm base
python3 "${HAPI:-$HERE/../cap/hapi_agent.py}" $PORT "$W/api.log" left-pad@1.3.0 > "$W/hapi.out" 2>&1 & PID=$!; trap 'kill $PID 2>/dev/null' EXIT; sleep 2
SVC="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
check() { # check <label> <dir>
  local out rc; out=$(cd "$2" && prettier --check . 2>&1); rc=$?
  echo "  [$1] \$ prettier --check .   exit $rc; $(printf '%s\n' "$out" | grep -c '^\[warn\] [^C]') files flagged: $(printf '%s\n' "$out" | grep '^\[warn\] [^C]' | sed 's/^\[warn\] //' | tr '\n' ' ' | cut -c1-600)"
}
echo "== npm $(npm --version), prettier $(prettier --version), left-pad 1.3.0"
check before "$W/base"
for mode in agent hosted vendored; do
  cp -a "$W/base" "$W/$mode"; cd "$W/$mode"
  "$BIN" scan --mode $mode --yes --json $SVC > "$W/$mode.json" 2> "$W/$mode.err"; rc=$?
  echo "  \$ socket-patch scan --mode $mode --yes   exit $rc; $(python3 -c "
import json,sys; e=json.load(open(sys.argv[1])); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, [w.get('code') for w in e.get('warnings',[])])" "$W/$mode.json" 2>&1 | cut -c1-200); git status: $(git status --short | tr '\n' ' ' | cut -c1-200)"
  echo "  [$mode] files under .socket/: $(find .socket -type f | grep -v '/blobs/' | sort | tr '\n' ' ' | cut -c1-400)"
  check "$mode" "$W/$mode"
  (cd "$W/$mode" && "$BIN" vex --output socket.vex.json $SVC > "$W/$mode.vex.out" 2>&1; echo "  [$mode] \$ socket-patch vex --output socket.vex.json   exit $?")
  check "$mode, with socket.vex.json" "$W/$mode"
done
