#!/bin/bash
# usage: flows.sh <socket-patch binary> <work dir> <pnpm> <label>    env: PORT (19320), TOOLS (tools/rows)
# The pair neither mode may create on a pnpm lock (#2263): a hosted package (is-odd@3.0.1) over a vendored
# dependency (is-number@6.0.0).  One patch service serves both.  After every step: a frozen install of the
# committed files in a fresh copy with an empty store.
#   A  vendor the dependency (`get <purl> --mode vendored`), then `scan --mode hosted` (the refusal or the takeover)
#   B  pin the dependent (`get <purl> --mode hosted`), then `scan --mode vendored` twice (the contract's two runs)
#   D  vendor the dependency, then `get <dependent> --mode hosted` (the refusal), then its remedy: `scan --mode hosted`
#   C  pin the dependent, then `get <dependency> --mode vendored` (the refusal), then its remedy: a plain `vendor` and the same `get` again
BIN=$1; W=$2; PN=$3; LABEL=$4; PORT=${PORT:-19320}; TOOLS=${TOOLS:?}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1 XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
mkdir -p $W
python3 $TOOLS/hapi.py $PORT $W/hapi-$LABEL.log is-odd@3.0.1 is-number@6.0.0 > $W/hapi-$LABEL.out 2>&1 & HP=$!
for i in $(seq 120); do [ -s $W/hapi-$LABEL.out ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('not json'); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c and c!='vendor_prebuilt_downloaded'])" $1; }
state() { # how each package is wired in the lock
  local lock=$(ls pnpm-lock.yaml pnpm-lock.json 2>/dev/null | head -1) o n
  o=registry; grep -q "is-odd@file:\|is-odd-3.0.1.*file:" $lock && o=vendored; grep -q "127.0.0.1:$PORT.*is-odd\|is-odd.*127.0.0.1:$PORT" $lock && o=hosted
  n=registry; grep -q "is-number@file:" $lock && n=vendored; grep -q "127.0.0.1:$PORT.*is-number\|is-number.*127.0.0.1:$PORT" $lock && n=hosted
  echo "is-odd $o, is-number $n"; }
fresh() { local f=$d/fresh-$1; rm -rf $f $f-store; mkdir -p $f; (cd $d/proj && tar cf - --exclude=node_modules --exclude=.git .) | (cd $f && tar xf -)
  ( cd $f; $PN install --frozen-lockfile --store-dir $f-store --config.virtualStoreType=project > $f.log 2>&1; rc=$?
    m1=unpatched; grep -qs socket-patched $(find node_modules -path '*node_modules/is-odd/index.js' | head -1) && m1=patched
    m2=unpatched; grep -qs socket-patched $(find node_modules -path '*node_modules/is-number/index.js' | head -1) && m2=patched
    echo "frozen install exit $rc [$(grep -o 'ERR_PNPM_[A-Z_]*' $f.log | sort -u | tr '\n' ' ')] is-odd $m1, is-number $m2" ); }
step() { # label, command...
  local name=$1; shift; "$@" > $d/$name.json 2> $d/$name.err; local rc=$?
  printf '  %-34s exit %s %s\n      lock: %s | %s\n' "$name" $rc "$(summ $d/$name.json)" "$(state)" "$(fresh $name)"; }
mk() { d=$W/$LABEL-$1; rm -rf $d; mkdir -p $d/proj; cd $d/proj
  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}\n' > package.json
  $PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1 || { echo "install failed"; tail -5 $d/install.log; }
  echo "== $LABEL flow $1"; }
if [ -z "$ONLY" ] || [ "$ONLY" = ABC ]; then
mk A
step get-dependency-vendored $BIN get pkg:npm/is-number@6.0.0 --mode vendored --yes --json $API
step scan-hosted            $BIN scan --mode hosted --yes --json $API
step scan-hosted-again      $BIN scan --mode hosted --yes --json $API
mk B
step get-dependent-hosted   $BIN get pkg:npm/is-odd@3.0.1 --mode hosted --yes --json $API
step scan-vendored          $BIN scan --mode vendored --yes --json $API
step scan-vendored-again    $BIN scan --mode vendored --yes --json $API
( cd $d/proj; $BIN vendor --check --json $API > $d/check.json 2>/dev/null; echo "  vendor --check                     exit $?" )
mk C
step get-dependent-hosted   $BIN get pkg:npm/is-odd@3.0.1 --mode hosted --yes --json $API
step get-dependency-vendored $BIN get pkg:npm/is-number@6.0.0 --mode vendored --yes --json $API
step vendor                 $BIN vendor --yes --json $API
step get-dependency-vendored-again $BIN get pkg:npm/is-number@6.0.0 --mode vendored --yes --json $API
( cd $d/proj; $BIN vendor --check --json $API > $d/check.json 2>/dev/null; echo "  vendor --check                     exit $?" )
fi
mk D
step get-dependency-vendored $BIN get pkg:npm/is-number@6.0.0 --mode vendored --yes --json $API
step get-dependent-hosted   $BIN get pkg:npm/is-odd@3.0.1 --mode hosted --yes --json $API
python3 -c "
import json,sys
e=json.load(open(sys.argv[1]))
for w in e.get('warnings') or []:
    if w.get('code')=='redirect_pnpm_local_dependency': print('      ', w.get('detail')[:400])" $d/get-dependent-hosted.json
step scan-hosted            $BIN scan --mode hosted --yes --json $API
kill $HP 2>/dev/null; wait $HP 2>/dev/null; exit 0
