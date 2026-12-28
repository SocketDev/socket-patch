#!/bin/bash
# rows.sh <work-dir> <cli> <tarball|dir|url|githttp|none> [mode]: a pnpm workspace
# where member `a` takes left-pad 1.3.0 from the registry and member `b` takes
# the same release from somewhere else (the published bytes). The scan in
# <mode> (vendored by default; hosted), then `vex`, `vendor --check`, the
# frozen install in a fresh clone and whose bytes each member holds there.
# `none` (with SINGLE=1) is the control: the registry copy alone.
# SINGLE=1: one package and no workspace, the copy under the dependency name
# `lp2` (pnpm 8 and older refuse a workspace lock in vendored mode).
# PNPMWS=<text> is appended to pnpm-workspace.yaml before the install
# (pnpm 12 writes the 13.0 lock with `lockfile:\\n  format: v13\\n`).
# CRED=<user:password> puts a credential in the githttp remote's URL, on
# `localhost` (a digit after the key's last `@` is #2675: read as a registry key).
# FIRSTJSON=1 runs the first scan with --json (its warnings[] and events).
# Against ../hapi.py (HAPI=<path>). PORT (default 8691), FPORT (8692).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8691}; FPORT=${FPORT:-8692}; HAPI=${HAPI:-$HERE/../hapi.py}
cd "$W"; spec=
npm pack left-pad@1.3.0 --silent >/dev/null 2>&1 && tar xzf left-pad-1.3.0.tgz && mv package pub
python3 "$HAPI" $PORT "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 3
sp() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok' | sed "s|$W|<W>|g" | cut -c1-640; return ${PIPESTATUS[0]}; }
spj() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>/dev/null; }
held() { if [ -n "${SINGLE:-}" ]; then for d in left-pad lp2; do echo "   node_modules/$d holds patched bytes: $(grep -c 'socket-patched' node_modules/$d/index.js 2>/dev/null)"; done
  else for m in a b; do echo "   member $m holds patched bytes: $(grep -c 'socket-patched' packages/$m/node_modules/left-pad/index.js 2>/dev/null)"; done; fi; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir -p proj/packages/a proj/packages/b && cd proj && git init -q .
case $SHAPE in
  tarball) mkdir vendor-tgz && cp ../left-pad-1.3.0.tgz vendor-tgz/; spec="file:../../vendor-tgz/left-pad-1.3.0.tgz" ;;
  dir) mkdir -p third_party && cp -a ../pub third_party/left-pad; spec="file:../../third_party/left-pad" ;;
  url) mkdir ../srv && cp ../left-pad-1.3.0.tgz ../srv/ && (cd ../srv && exec python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1) & PIDS="$PIDS $!"; sleep 1; spec="http://127.0.0.1:$FPORT/left-pad-1.3.0.tgz" ;;
  githttp) mkdir ../fork && cp -a ../pub/. ../fork/ && (cd ../fork && git init -q . && G add -A && G commit -qm fork && git tag v1.3.0); mkdir ../srv && git clone -q --bare ../fork ../srv/fork.git && (cd ../srv/fork.git && git update-server-info); (cd ../srv && exec python3 -m http.server $FPORT --bind 127.0.0.1 >/dev/null 2>&1) & PIDS="$PIDS $!"; sleep 1; spec="git+http://${CRED:+$CRED@localhost}${CRED:-127.0.0.1}:$FPORT/fork.git#v1.3.0"; [ -n "${CRED:-}" ] && spec="git+http://$CRED@localhost:$FPORT/fork.git#v1.3.0" ;;
esac
if [ -n "${SINGLE:-}" ]; then
  # One package, no workspace: the copy sits under another dependency name.
  rmdir packages/a packages/b packages
  spec=$(printf '%s' "$spec" | sed 's|file:\.\./\.\./|file:./|')
  if [ "$SHAPE" = none ]; then printf '{"name":"root","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > package.json
  else printf '{"name":"root","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","lp2":"%s"}}\n' "$spec" > package.json; fi
else
printf '{"name":"root","version":"1.0.0","private":true}\n' > package.json
printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml
printf '{"name":"a","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > packages/a/package.json
printf '{"name":"b","version":"1.0.0","private":true,"dependencies":{"left-pad":"%s"}}\n' "$spec" > packages/b/package.json
fi
[ -n "${PNPMWS:-}" ] && printf '%b' "$PNPMWS" >> pnpm-workspace.yaml
CI=1 pnpm install --silent >"$W/inst.log" 2>&1; echo "install: exit=$? ($(pnpm --version), lock $(grep -m1 -o "lockfileVersion.*" pnpm-lock.yaml | tr -d "\"',:" | cut -d' ' -f2))"
printf 'node_modules/\n' > .gitignore; G add -A >/dev/null 2>&1; G commit -qm init
echo "lock keys: $(sed -n '/^packages:/,/^snapshots:/p' pnpm-lock.yaml | grep "^  [^ ]\|^\t\t\"" | tr -d '\n\t' | cut -c1-300)"
if [ -z "${FIRSTJSON:-}" ]; then echo "== scan --mode $MODE --yes"; sp "$W/proj" scan --mode $MODE --yes; echo "exit=$?"; fi
echo "== scan --mode $MODE --yes --json (FIRSTJSON=${FIRSTJSON:-0}: 1 = the first scan): warnings and events"; spj "$W/proj" scan --mode $MODE --yes --json | sed "s|$W|<W>|g" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print("status", d.get("status")); [print(" ", w.get("code"), "|", (w.get("detail") or "")[:420]) for w in d.get("warnings",[])]; [print("  event", e.get("action"), e.get("errorCode"), (e.get("error") or "")[:200]) for e in d.get("events",[])]
except Exception as e: print("unparsed", e)'
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
CI=1 pnpm install --silent >"$W/inst2.log" 2>&1; echo "== pnpm install after the scan: exit=$?"
held
for c in "vex --product pkg:npm/root@1.0.0" "vendor --check" "apply --check"; do echo "== $c"; out=$(sp "$W/proj" $c); code=$?; printf '%s\n' "$out" | grep -v '^\s*$' | grep -i 'status\|justification\|warn\|error\|not \|copy\|verified\|left-pad\|unpatched\|attest' | head -${LINES_MAX:-12}; echo "exit=$code"; done
cd "$W" && git clone -q proj fresh && cd fresh && CI=1 pnpm install --frozen-lockfile --silent >"$W/ci.log" 2>&1; echo "== fresh clone: frozen install exit=$?"
held
