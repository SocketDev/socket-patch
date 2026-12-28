#!/bin/bash
# rows.sh <work-dir> <cli> <rule> [mode]: an npm project (left-pad 1.3.0 from
# the registry) whose .gitignore holds <rule> beside node_modules/. The scan
# in <mode> (vendored by default; agent, hosted), what git would commit, then
# a fresh clone of that commit: `npm ci`, whose bytes it holds, and `list`,
# `apply --check`, `vex`, the scan again, `rollback` there.
# Against ../hapi.py (HAPI=<path>). PORT (default 8641).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; RULE=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8641}; HAPI=${HAPI:-$HERE/../hapi.py}
cd "$W"
python3 "$HAPI" $PORT "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 3
sp() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok' | sed "s|$W|<W>|g" | cut -c1-420; return ${PIPESTATUS[0]}; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir proj && cd proj && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > package.json
npm install --silent >"$W/inst.log" 2>&1; echo "install: exit=$?"
printf 'node_modules/\n%s\n' "$RULE" > .gitignore; G add -A >/dev/null 2>&1; G commit -qm init
echo "== scan --mode $MODE --yes"; sp "$W/proj" scan --mode $MODE --yes; echo "exit=$?"
echo "== git status --short --ignored"; git status --short --ignored | grep -v node_modules | head -20
G add -A >/dev/null 2>&1; G commit -qm patched; echo "== committed: $(git ls-files | grep -c '^.socket/') files under .socket/; manifest tracked: $(git ls-files | grep -c 'manifest.json')"
cd "$W" && git clone -q proj fresh && cd fresh
npm ci --silent >"$W/ci.log" 2>&1; echo "== fresh clone: npm ci exit=$? patched bytes: $(grep -c 'socket-patched' node_modules/left-pad/index.js)"
for c in "list" "apply --check" "apply" "vex --product pkg:npm/app@1.0.0" "scan --mode $MODE --yes" "rollback --yes"; do
  echo "== fresh: $c"; out=$(sp "$W/fresh" $c); code=$?; printf '%s\n' "$out" | head -${LINES_MAX:-14}; echo "exit=$code"
done
echo "== fresh: git status --short"; git status --short | head; echo "patched bytes after: $(grep -c 'socket-patched' node_modules/left-pad/index.js 2>/dev/null)"
