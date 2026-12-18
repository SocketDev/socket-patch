#!/bin/bash
# y3row.sh <label> <port> <yarn: y3|y4|y49> : scan a berry project in both modes against hapi.py (ms@2.1.3),
# print each refusal, follow the printed remedy with that yarn, scan again.
R=${ROWS_HOME:?a work dir (holds sp-main, tools/node_modules/<y3|y4> and proj/<label>/proj)}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PORT=$2; Y="node $R/tools/node_modules/$3/bin/yarn.js"; Y4JS=$R/tools/node_modules/y4/bin/yarn.js
d=$R/proj/$label; w=$d/run-$PORT; rm -rf $w; mkdir -p $w; cp -r $d/proj $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
SP=$R/sp-main; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
HAPI_BERRY=$Y4JS python3 $HERE/../hapi.py $PORT $w/hapi.log ms@2.1.3 > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:400]); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:600])
for wn in e.get('warnings',[]) or []: print('   warning', str(wn)[:600])
"; }
snap() { (cd $w/proj; find . -path ./node_modules -prune -o -path ./.yarn -prune -o -type f -print | sort | xargs sha256sum) > $w/$1.snap; }
for MODE in hosted vendored; do
  snap before
  $SP scan --mode $MODE --yes --json $API > $w/s-$MODE.json 2>$w/s-$MODE.err; echo " scan --mode $MODE: exit $?"; summ $w/s-$MODE.json
  snap after; cmp -s $w/before.snap $w/after.snap && echo "  project files: unchanged" || { echo "  project files CHANGED"; diff $w/before.snap $w/after.snap | head; }
done
echo " human output (hosted):"; $SP scan --mode hosted --yes $API 2>&1 | sed 's/^/   | /' | head -30
echo " remedy: re-run yarn install ($3 $($Y --version)); cacheKey before: $(grep cacheKey yarn.lock)"
(unset CI; $Y install > $w/remedy.log 2>&1; echo "  yarn install exit $?"); echo "  cacheKey after: $(grep cacheKey yarn.lock); rc: $(tr '\n' ' ' < .yarnrc.yml)"
for MODE in hosted vendored; do
  $SP scan --mode $MODE --yes --json $API > $w/s2-$MODE.json 2>$w/s2-$MODE.err; echo " scan --mode $MODE after the remedy: exit $?"; summ $w/s2-$MODE.json
  [ "$MODE" = hosted ] && git -C $w/proj status >/dev/null 2>&1
done
kill $HPID 2>/dev/null
