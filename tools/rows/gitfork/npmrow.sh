#!/bin/bash
# npmrow.sh <work-dir> <cli> <same|changed|registry> [tool]: agent mode over a
# package the project takes from a git fork that keeps the registry release's
# name and version (left-pad 1.3.0). `same`: the fork holds the published
# bytes; `changed`: the fork changed one line of the patched file; `registry`:
# the control, the release from the registry with one line edited by hand.
# tool: npm (default), pnpm, yarn1, bun. PORT (default 8611) is the stand-in's.
# Refuses a work directory that exists. Needs the tool, git and the registry.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; TOOL=${4:-npm}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8611}; PURL=pkg:npm/left-pad@1.3.0; UUID=a1111111-1111-4111-8111-111111111111
cd "$W"
npm pack left-pad@1.3.0 --silent >/dev/null 2>&1 && tar xzf left-pad-1.3.0.tgz && mv package pub
cp pub/index.js before.js; { cat pub/index.js; printf '\n// socket-patched\n'; } > after.js
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID package/index.js "$W/before.js" "$W/after.js" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir fork && cp -a pub/. fork/ && (cd fork && git init -q . && git config user.email a@b.c && git config user.name a
  [ "$SHAPE" = changed ] && sed -i '1s|^|/* the fork: one line more */\n|' index.js
  git add -A && git commit -qm fork && git tag v1.3.0)
mkdir proj && cd proj && git init -q .
case $SHAPE in
  registry) spec='1.3.0' ;;
  *) spec="git+file://$W/fork#v1.3.0" ;;
esac
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"%s"}}\n' "$spec" > package.json
case $TOOL in
  npm) npm install --silent >/dev/null 2>&1 ;;
  pnpm) pnpm install --silent >/dev/null 2>&1 ;;
  yarn1) yarn install --silent >/dev/null 2>&1 ;;
  bun) bun install --silent >/dev/null 2>&1 ;;
esac
echo "install: exit=$? installed=$(node -p 'require("left-pad/package.json").version' 2>&1)"
[ "$SHAPE" = registry ] && sed -i '1s|^|/* edited by hand */\n|' "$(node -p 'require.resolve("left-pad")')"
f() { node -p 'require.resolve("left-pad")'; }
state() { if cmp -s "$(f)" "$W/after.js"; then echo patched; elif cmp -s "$(f)" "$W/before.js"; then echo published; else echo "own bytes"; fi; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
echo "lock: $(grep -h -m1 -i 'left-pad.*git\|resolved.*left-pad\|tarball.*left-pad\|left-pad@' package-lock.json pnpm-lock.yaml yarn.lock bun.lock 2>/dev/null | head -1 | cut -c1-160)"
row() { label=$1; shift; out=$(sp "$@"); code=$?; echo "$label: exit=$code file=[$(state)] $(printf '%s\n' "$out" | grep -m2 -i 'error\|warning\|skip\|mismatch\|does not match\|reinstall\|not installed\|in sync\|not_affected\|applied\|patched' | tr '\n' '|' | cut -c1-330)"; printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
row "scan --mode agent --yes" scan --mode agent --yes
echo "record: $(python3 -c 'import json,sys; m=json.load(open(".socket/manifest.json")); print(list(m.get("patches",{}).keys()))' 2>&1 | tail -1)"
row "apply" apply
row "apply --check" apply --check
row "vex" vex --output "$W/vex.json"
[ -f "$W/vex.json" ] && echo "vex doc: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex.json" 2>&1 | cut -c1-300)"
row "rollback --yes" rollback --yes
row "apply (after rollback)" apply
