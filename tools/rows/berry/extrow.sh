#!/bin/bash
# usage: extrow.sh <label> <port> <mode> <undo command...> -- <pkg>[=<file>]...
#   env: ROWS_HOME (holds sp-main and proj/<label>/proj), YBJS (yarn.js of `npm i @yarnpkg/cli-dist@<v>`),
#        PRE (a command run between the scan and the undo: $SP, $API, $w and summ are in scope), DIFFN
# One Yarn berry project against ../hapi.py: the scan, an immutable install of the pinned state, the undo,
# the lock against the pre-scan lock, an immutable install of the undone state. The project is copied, so a
# `.yarnrc.yml` in proj/<label>/ is an rc file above it. Hosted rows need `unsafeHttpWhitelist: ["127.0.0.1"]`.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd)
YBJS=${YBJS:-$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js}; YB="node $YBJS"
label=$1; PORT=$2; MODE=$3; shift 3; UNDO=(); while [ "$1" != "--" ]; do UNDO+=("$1"); shift; done; shift; PKGS="$@"
d=$R/proj/$label; w=$d/run-$PORT; rm -rf $w; mkdir -p $w/proj; (cd $d/proj && tar cf - --exclude=node_modules --exclude=.yarn .) | (cd $w/proj && tar xf -); cp -r $w/proj $w/orig; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
SP=${SP:-$R/sp-main}; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
HAPI_BERRY=$YBJS python3 $HERE/../hapi.py $PORT $w/hapi.log $PKGS > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge $(echo $PKGS | wc -w) ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:400]); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:400])
for wn in e.get('warnings',[]) or []: print('   warning', str(wn)[:400])
"; }
frozen() { (unset CI; YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable > $w/$1.log 2>&1; echo "  yarn install --immutable [$1]: exit $?"; grep -m4 'YN0028\|YN0018\|YN0001\|Error' $w/$1.log | cut -c1-200); }
echo "== $label $MODE ($PKGS)"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
[ -n "$PRE" ] && eval "$PRE"
cp yarn.lock $w/yarn.lock.pinned
frozen pinned
$SP "${UNDO[@]}" --yes --json $API > $w/u1.json 2>$w/u1.err; echo " ${UNDO[*]} exit $?"; summ $w/u1.json
echo " lock diff against the pre-scan lock:"; diff $w/orig/yarn.lock yarn.lock | head -${DIFFN:-12}
for f in package.json .yarnrc.yml; do cmp -s $w/orig/$f $f || echo "  $f DIFFERS"; done
echo "  .socket: $(find .socket -type f 2>/dev/null | wc -l) files"
frozen undone
kill $HPID 2>/dev/null
