#!/bin/bash
# pnpmonly.sh <work-dir> <cli> <git|tarball|dir|url> [tool]: vendored (and
# hosted) mode over a project whose ONLY copy of left-pad 1.3.0 is not the
# registry's: a git remote, a `file:` tarball, a `file:` directory or a URL
# tarball, each the published bytes under the published name and version.
# tool: pnpm (default), npm, yarn1, vlt (VLT_JS=<vlt.js of `npm i vlt`>). The vendored scan, the remedy it prints
# (the tool's install), the scan again; then `--dry-run --json` and hosted.
# `githttp` is `git` over loopback HTTP (a bare clone, the dumb protocol on
# FPORT): pnpm 8.15.9 hangs resolving a `git+file://` spec here. Another pnpm:
# put a shim named `pnpm` first on PATH. LOCKTAIL=1 prints the lock's packages.
# Against ../hapi.py (HAPI=<path>). PORT (default 8631), FPORT (8632) for url.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; TOOL=${4:-pnpm}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8631}; FPORT=${FPORT:-8632}; HAPI=${HAPI:-$HERE/../hapi.py}
cd "$W"
npm pack left-pad@1.3.0 --silent >/dev/null 2>&1 && tar xzf left-pad-1.3.0.tgz && mv package pub
python3 "$HAPI" $PORT "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
API=$!; PIDS="$API"
trap 'kill $PIDS 2>/dev/null' EXIT; sleep 2
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir proj && cd proj && git init -q .
case $SHAPE in
  git) mkdir ../fork && cp -a ../pub/. ../fork/ && (cd ../fork && git init -q . && git config user.email a@b.c && git config user.name a && git add -A && git commit -qm fork && git tag v1.3.0); spec="git+file://$W/fork#v1.3.0" ;;
  githttp) mkdir ../fork && cp -a ../pub/. ../fork/ && (cd ../fork && git init -q . && git config user.email a@b.c && git config user.name a && git add -A && git commit -qm fork && git tag v1.3.0); mkdir ../srv && git clone -q --bare ../fork ../srv/fork.git && (cd ../srv/fork.git && git update-server-info) && (cd ../srv && python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1 &) ; sleep 1; PIDS="$PIDS $(pgrep -f "http.server $FPORT" | head -1)"; spec="git+http://127.0.0.1:$FPORT/fork.git#v1.3.0" ;;
  tarball) mkdir vendor-tgz && cp ../left-pad-1.3.0.tgz vendor-tgz/; spec="file:./vendor-tgz/left-pad-1.3.0.tgz" ;;
  dir) mkdir -p third_party && cp -a ../pub third_party/left-pad; spec="file:./third_party/left-pad" ;;
  url) mkdir ../srv && cp ../left-pad-1.3.0.tgz ../srv/ && (cd ../srv && python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1 &) ; sleep 1; PIDS="$PIDS $(pgrep -f "http.server $FPORT" | head -1)"; spec="http://127.0.0.1:$FPORT/left-pad-1.3.0.tgz" ;;
esac
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"%s"}}\n' "$spec" > package.json
inst() { case $TOOL in npm) npm install --silent ;; pnpm) pnpm install --silent ;; yarn1) yarn install --silent ;; vlt) node "$VLT_JS" install --registry=https://registry.npmjs.org/ ;; esac >"$W/inst.log" 2>&1; }
inst; echo "install: exit=$? installed=$(node -p 'require("left-pad/package.json").version' 2>&1)"
printf 'node_modules/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
echo "lock entry: $(grep -m1 -A3 "left-pad@\|node_modules/left-pad\"" pnpm-lock.yaml package-lock.json yarn.lock vlt-lock.json 2>/dev/null | grep -v '^--' | sed 's/^[^:]*[:-] *//' | tr '\n' ' ' | tr -s ' ' | cut -c1-330)"
show() { printf '%s\n' "$1" | grep -i 'error\|warning\|not found\|not_found\|rewritable\|install' | sed "s|$W|<W>|g" | cut -c1-560 | head -4 | sed 's/^/    /'; }
out=$(sp scan --mode vendored --yes); echo "scan --mode vendored --yes: exit=$?"; show "$out"
inst; echo "the remedy ($TOOL install): exit=$? lock changed: $(git status --short | tr '\n' ' ')"
out=$(sp scan --mode vendored --yes); echo "scan --mode vendored --yes, again: exit=$?"; show "$out"
out=$(sp scan --mode vendored --dry-run --json); echo "scan --mode vendored --dry-run --json: exit=$? $(printf '%s' "$out" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print([(e.get("action"), e.get("errorCode")) for e in d.get("events",[])][:4], d.get("status"))
except Exception as e: print("unparsed", e)')"
out=$(sp scan --mode hosted --yes); echo "scan --mode hosted --yes: exit=$?"; show "$out"
[ -n "${LOCKTAIL:-}" ] && { echo "lock ($(head -1 pnpm-lock.yaml 2>/dev/null)):"; sed -n '/^packages:/,$p' pnpm-lock.yaml 2>/dev/null | grep -v '^$' | sed "s|$W|<W>|g" | cut -c1-200 | head -8; }
