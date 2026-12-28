#!/bin/bash
# npmmodes.sh <work-dir> <cli> <same|changed> <tool>: hosted and vendored mode
# over a project whose only copy of left-pad 1.3.0 is a git fork that keeps
# the registry release's name and version. tool: npm, pnpm, yarn1, bun.
# Against ../hapi.py (HAPI=<path>, default beside the ledger's rows).
# After each scan: the lock's lines that changed, the tool's frozen install
# in a fresh checkout, and whose bytes that install holds.
# PORT (default 8621). Refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; TOOL=$4; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8621}; HAPI=${HAPI:-$HERE/../hapi.py}
cd "$W"
npm pack left-pad@1.3.0 --silent >/dev/null 2>&1 && tar xzf left-pad-1.3.0.tgz && mv package pub
python3 "$HAPI" $PORT "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 2
sp() { d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir fork && cp -a pub/. fork/ && (cd fork && git init -q . && git config user.email a@b.c && git config user.name a
  [ "$SHAPE" = changed ] && sed -i '1s|^|/* the fork: one line more */\n|' index.js
  git add -A && git commit -qm fork && git tag v1.3.0)
mkdir fresh && cd fresh && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"git+file://%s/fork#v1.3.0"}}\n' "$W" > package.json
inst() { case $TOOL in npm) npm install --silent ;; pnpm) pnpm install --silent ;; yarn1) yarn install --silent ;; bun) bun install --silent ;; esac >/dev/null 2>&1; }
frozen() { case $TOOL in npm) npm ci --silent ;; pnpm) pnpm install --frozen-lockfile --silent ;; yarn1) yarn install --frozen-lockfile --silent ;; bun) bun install --frozen-lockfile --silent ;; esac 2>&1 | tail -3; return ${PIPESTATUS[0]}; }
inst; echo "install: exit=$?"
printf 'node_modules/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
cd "$W"
whose() { f=$(cd "$1" && node -p 'require.resolve("left-pad")' 2>/dev/null) || { echo "not installed"; return; }
  if cmp -s "$f" "$W/fork/index.js"; then [ "$SHAPE" = same ] && echo "the fork's (= published)" || echo "the fork's"; elif grep -q 'socket-patched' "$f"; then echo "SOCKET'S BUILD of the registry release"; elif cmp -s "$f" "$W/pub/index.js"; then echo "the registry's"; else echo other; fi; }
for mode in hosted vendored; do
  d=$mode; cp -a fresh $d
  out=$(sp "$W/$d" scan --mode $mode --yes); code=$?
  echo "scan --mode $mode --yes: exit=$code $(printf '%s\n' "$out" | grep -i -m3 'warning\|error\|skip\|redirected\|vendored\|not patched\|unpatched\|git' | tr '\n' '|' | cut -c1-520)"
  printf '%s\n' "--- $mode (exit $code)" "$out" >> "$W/out.log"
  echo "  changed: $(cd $d && git status --short | tr '\n' ' ' | cut -c1-200)"
  echo "  lock diff: $(cd $d && git diff -U0 -- package-lock.json pnpm-lock.yaml yarn.lock bun.lock package.json 2>/dev/null | grep '^[+-][^+-]' | cut -c1-170 | head -8 | tr '\n' '|')"
  out=$(sp "$W/$d" vex --output "$W/vex-$mode.json"); echo "  vex: exit=$? $(printf '%s\n' "$out" | grep -i -m2 'warning\|error\|omitting' | tr '\n' '|' | cut -c1-300) $( [ -f "$W/vex-$mode.json" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex-$mode.json" | cut -c1-200)"
  c=$mode-checkout; mkdir $c && (cd $d && git ls-files -co --exclude-standard -z | xargs -0 -I{} cp --parents {} "$W/$c/" 2>/dev/null)
  o=$(cd $c && frozen); echo "  frozen install in a fresh checkout: exit=$? installed: $(whose $c) $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-200)"
done
