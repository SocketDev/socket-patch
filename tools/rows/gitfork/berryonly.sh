#!/bin/bash
# berryonly.sh <work-dir> <cli> <git|tarball|dir|url>: pnpmonly.sh's rows
# under Yarn berry (YBJS=<yarn.js>, 4.19.0 here). The ONLY copy of left-pad
# 1.3.0 is not the registry's. The vendored scan, the remedy it prints, the
# scan again, `--dry-run --json`, the hosted scan.
# Berry refuses a `git+file://` spec ("Invalid URL"), so the git shape serves
# a bare clone over loopback HTTP (the dumb protocol) on FPORT.
# Against ../hapi.py with HAPI_BERRY. PORT (default 8641), FPORT (8642).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8641}; FPORT=${FPORT:-8642}; HAPI=${HAPI:-$HERE/../hapi.py}
Y() { node "$YBJS" "$@"; }
cd "$W"
npm pack left-pad@1.3.0 --silent >/dev/null 2>&1 && tar xzf left-pad-1.3.0.tgz && mv package pub
HAPI_BERRY=$YBJS python3 "$HAPI" $PORT "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
API=$!; PIDS="$API"
trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir proj && cd proj && git init -q .
case $SHAPE in
  git) mkdir ../fork && cp -a ../pub/. ../fork/ && (cd ../fork && git init -q . && git config user.email a@b.c && git config user.name a && git add -A && git commit -qm fork && git tag v1.3.0); mkdir ../srv && git clone -q --bare ../fork ../srv/fork.git && (cd ../srv/fork.git && git update-server-info) && (cd ../srv && python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1 &) ; sleep 1; PIDS="$PIDS $(pgrep -f "http.server $FPORT" | head -1)"; spec="http://127.0.0.1:$FPORT/fork.git#v1.3.0" ;;
  tarball) mkdir vendor-tgz && cp ../left-pad-1.3.0.tgz vendor-tgz/; spec="file:./vendor-tgz/left-pad-1.3.0.tgz" ;;
  dir) mkdir -p third_party && cp -a ../pub third_party/left-pad; spec="file:./third_party/left-pad" ;;
  portal) mkdir -p third_party && cp -a ../pub third_party/left-pad; spec="portal:./third_party/left-pad" ;;
  url) mkdir ../srv && cp ../left-pad-1.3.0.tgz ../srv/ && (cd ../srv && python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1 &) ; sleep 1; PIDS="$PIDS $(pgrep -f "http.server $FPORT" | head -1)"; spec="http://127.0.0.1:$FPORT/left-pad-1.3.0.tgz" ;;
esac
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"%s"}}\n' "$spec" > package.json
printf 'nodeLinker: node-modules\nenableGlobalCache: false\nunsafeHttpWhitelist: ["127.0.0.1"]\nenableTelemetry: false\napprovedGitRepositories: ["**"]\n' > .yarnrc.yml
inst() { Y install >"$W/inst.log" 2>&1; }
inst; echo "install: exit=$? installed=$(node -p 'require("left-pad/package.json").version' 2>&1)"
printf 'node_modules/\n.yarn/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
echo "lock entry: $(grep -m1 -A3 '^"\?left-pad@' yarn.lock | tr '\n' ' ' | tr -s ' ' | sed "s|$W|<W>|g" | cut -c1-330)"
show() { printf '%s\n' "$1" | grep -i 'error\|warning\|not found\|not_found\|rewritable\|install\|conflict\|skip' | sed "s|$W|<W>|g" | cut -c1-700 | head -5 | sed 's/^/    /'; }
out=$(sp scan --mode vendored --yes); echo "scan --mode vendored --yes: exit=$?"; show "$out"
inst; echo "the remedy (yarn install): exit=$? changed: $(git status --short | tr '\n' ' ')"
out=$(sp scan --mode vendored --yes); echo "scan --mode vendored --yes, again: exit=$?"; show "$out"
out=$(sp scan --mode vendored --dry-run --json); echo "scan --mode vendored --dry-run --json: exit=$? $(printf '%s' "$out" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print([(e.get("action"), e.get("errorCode")) for e in d.get("events",[])][:4], d.get("status"))
except Exception as e: print("unparsed", e)')"
out=$(sp scan --mode hosted --yes); echo "scan --mode hosted --yes: exit=$?"; show "$out"
echo "after hosted: changed: $(git status --short | tr '\n' ' ')"
