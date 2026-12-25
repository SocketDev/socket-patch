#!/bin/bash
# usage: route.sh <work-root> <cli> [<second cli>]
#   env: HAPI (path of hapi.py), PORT (8491); pnpm >= 11.20 first on PATH
# The hosted registry route over a lock that holds `packageExtensionsChecksum` and
# `pnpmfileChecksum`: where the scan puts the lock's first `overrides:` section, whether pnpm
# keeps the lock byte for byte, and (with a second binary) whether both write the same lock.
# Both binaries scan a copy of one project against one hapi.py, so the patched bytes are the same.
root=${1:?}; mkdir -p "$root"; w=$(mktemp -d "$root/route.XXXXXX"); PORT=${PORT:-8491}
mkdir -p "$w/P" "$w/home" "$w/store"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 HOME="$w/home" NO_PROXY=127.0.0.1,localhost \
  npm_config_store_dir="$w/store" CI=1
python3 "${HAPI:?}" $PORT "$w/hapi.log" ms@2.1.3 > "$w/hapi.out" 2>&1 & hpid=$!
trap 'kill $hpid 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
keys() { grep -o '^[a-zA-Z][a-zA-Z]*' "$1" | tr '\n' ' '; }
cd "$w/P"
printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"pnpm@%s","dependencies":{"ms":"2.1.3","is-number":"7.0.0"}}\n' "$(pnpm --version)" > package.json
printf 'module.exports = { hooks: { readPackage(pkg) { return pkg; } } };\n' > .pnpmfile.cjs
printf 'packages:\n  - .\npackageExtensions:\n  is-number@7:\n    peerDependenciesMeta:\n      left-pad:\n        optional: true\n' > pnpm-workspace.yaml
pnpm install > "$w/mk.log" 2>&1; echo "== pnpm $(pnpm --version), first install: exit $?; keys: $(keys pnpm-lock.yaml)"
n=0
for cli in "$2" ${3:+"$3"}; do
  n=$((n+1)); cp -r "$w/P" "$w/scan$n"; cd "$w/scan$n"
  "$cli" scan --mode hosted --yes --json $API > scan.json 2> scan.err; echo "  [binary $n] scan --mode hosted: exit $? $(python3 -c "
import json; e=json.load(open('scan.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, sorted({x.get('code') for x in e.get('warnings',[])}), (e.get('redirect') or {}).get('rewrittenFiles'))")"
  echo "    the scan's lock, top-level keys: $(keys pnpm-lock.yaml)"
  grep -n -A2 '^overrides:' pnpm-lock.yaml | sed 's/^/      /'
  cp pnpm-lock.yaml "$w/scan$n.lock"
  pnpm install --frozen-lockfile > inst.log 2>&1; echo "    frozen install: exit $?  ms: $(head -1 node_modules/ms/index.js 2>/dev/null | grep -o socket-patched || echo upstream)"
  for c in "install --lockfile-only" "dedupe" "update"; do pnpm $c > again.log 2>&1; echo "    pnpm $c: exit $?; lock: $(cmp -s pnpm-lock.yaml "$w/scan$n.lock" && echo "the scan's, byte for byte" || echo "CHANGED; keys: $(keys pnpm-lock.yaml)")"; done
done
[ $n -eq 2 ] && { cmp -s "$w/scan1.lock" "$w/scan2.lock" && echo "  both binaries wrote the same lock, byte for byte" || { echo "  the two binaries' locks DIFFER:"; diff "$w/scan1.lock" "$w/scan2.lock" | head -20; }; }
