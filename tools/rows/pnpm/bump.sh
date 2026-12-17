#!/bin/bash
# usage: bump.sh <label> <pnpm-bin>   (vendored, then the parent moves)
S=${ROWS_HOME:?a work dir holding sp-main (and sp-old for dif.sh); projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; PORT=${PORT:-8471}
d=$S/tar/$label; w=$d/${WD:-bump}; rm -rf $w; mkdir -p $w; cp -r $d/proj $w/proj; cp -r $d/proj $w/ref
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PNF="--store-dir $d/store --config.virtualStoreType=project"
fresh() { local f=$w/$1; rm -rf $f $w/$1-store; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules --exclude=.git .) | (cd $f && tar xf -)
  (cd $f && $PN install --frozen-lockfile --store-dir $w/$1-store --config.virtualStoreType=project > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?"; grep -m3 'ERR_PNPM' $w/$1.log | cut -c1-400
   for p in supports-color ms has-flag; do for f2 in $(find node_modules -path "*node_modules/$p/index.js" 2>/dev/null | head -3); do echo "    $(echo $f2 | cut -c1-60): $(head -1 $f2 | cut -c1-30)"; done; done) }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored') or ev.get('action') not in ('applied','downloaded','verified','skipped','removed'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:300])
"; }
# the reference: the same bump on the unpatched project
(cd $w/ref && $PN add ${MOVE:-chalk@4.1.1} $PNF > $w/ref-add.log 2>&1; echo "ref add exit $?")
cd $w/proj
$SP scan --mode vendored --yes --json $API > $w/scan1.json 2> $w/scan1.err; echo "scan exit $?"
$PN install $PNF > $w/inst.log 2>&1; echo "install after vendoring exit $?"
$PN add ${MOVE:-chalk@4.1.1} $PNF > $w/add.log 2>&1; echo "pnpm add ${MOVE:-chalk@4.1.1} exit $?"; grep -m3 'ERR_PNPM\|WARN' $w/add.log | cut -c1-300
echo "-- overrides now:"; sed -n '/^overrides:/,/^$/p' pnpm-workspace.yaml; grep -n 'chalk@\|supports-color' pnpm-lock.yaml | head -12 | cut -c1-200
fresh afterbump
$SP vendor --check --json $API > $w/check1.json 2>&1; echo "vendor --check exit $?"; summ $w/check1.json
$SP vex $API > $w/vex1.json 2> $w/vex1.err; echo "vex exit $?"; tail -2 $w/vex1.err | cut -c1-300
echo "-- re-scan"
$SP scan --mode vendored --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "scan exit $?"; summ $w/scan2.json
echo "-- overrides now:"; sed -n '/^overrides:/,/^$/p' pnpm-workspace.yaml
fresh afterrescan
cp pnpm-lock.yaml $w/lk; $PN install --lockfile-only $PNF > $w/relock.log 2>&1; echo "relock exit $? changed: $(cmp -s pnpm-lock.yaml $w/lk && echo no || echo YES)"
$SP vendor --check --json $API > $w/check2.json 2>&1; echo "vendor --check exit $?"
echo "-- undo"
$SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; echo "revert exit $?"; summ $w/undo.json
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do cmp -s $f $w/ref/$f && echo "  $f: as the unpatched bump" || { echo "  $f: DIFFERS from the unpatched bump"; diff $w/ref/$f $f | head -14; }; done
