#!/bin/bash
# usage: row.sh <label> <pnpm-bin> <mode>
S=${ROWS_HOME:?a work dir holding sp-main (and sp-old for dif.sh); projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; mode=$3; PORT=${PORT:-8471}
d=$S/tar/$label; w=$d/$mode; rm -rf $w; mkdir -p $w; cp -r $d/proj $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
lock=pnpm-lock.yaml
fresh() { # fresh <name>: copy without node_modules, frozen install, cold store, print marker lines
  local f=$w/$1; rm -rf $f $w/$1-store; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules --exclude=.git .) | (cd $f && tar xf -)
  (cd $f && $PN install --frozen-lockfile --store-dir $w/$1-store --config.virtualStoreType=project > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?"; grep -m3 'ERR_PNPM\|WARN' $w/$1.log | cut -c1-300
   for p in supports-color ms has-flag; do for f2 in $(find node_modules -path "*node_modules/$p/index.js" 2>/dev/null | head -3); do echo "    $f2: $(head -1 $f2 | cut -c1-40)"; done; done)
}
relock() { cp $lock $w/before-relock; $PN install --lockfile-only --store-dir $d/store --config.virtualStoreType=project > $w/relock.log 2>&1; echo "  relock exit $? changed: $(cmp -s $lock $w/before-relock && echo no || echo YES)"; cmp -s $lock $w/before-relock || diff $w/before-relock $lock | head -20; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') not in ('applied','downloaded','verified'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:260])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:260])
"; }
echo "== $label $mode: scan"
$SP scan --mode $mode --yes --json $API > $w/scan1.json 2> $w/scan1.err; echo "  exit $?"; summ $w/scan1.json
git -c core.safecrlf=false diff --no-index --stat $d/orig/$lock $lock | tail -1
fresh fresh1
relock
echo "== second scan"; cp $lock $w/l1; cp pnpm-workspace.yaml $w/w1; cp package.json $w/p1
$SP scan --mode $mode --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  exit $?"; summ $w/scan2.json
echo "  changed: lock $(cmp -s $lock $w/l1 && echo no || echo YES) ws $(cmp -s pnpm-workspace.yaml $w/w1 && echo no || echo YES) pkg $(cmp -s package.json $w/p1 && echo no || echo YES)"
if [ $mode = vendored ]; then $SP vendor --check --json $API > $w/check.json 2>&1; echo "  vendor --check exit $?"; fi
# A hosted pin has no local record: vex asks the patch service, and reads the copy a frozen install made.
if [ $mode = hosted ]; then (cd $w/fresh1 && $SP vex $API > $w/vex.json 2> $w/vex.err); else $SP vex --offline > $w/vex.json 2> $w/vex.err; fi; echo "  vex exit $? statements: $(python3 -c "import json;d=json.load(open('$w/vex.json'));print(sorted((s.get('status'),p.get('@id','')[:40]) for s in d.get('statements',[]) for p in s.get('products',[{}])[:1]))" 2>&1 | cut -c1-300)"
echo "== undo"
if [ $mode = vendored ]; then $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; else $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err; fi; echo "  exit $?"; summ $w/undo.json
for f in package.json pnpm-workspace.yaml $lock; do cmp -s $f $d/orig/$f && echo "  $f: byte for byte" || { echo "  $f: DIFFERS"; diff $d/orig/$f $f | head -12; }; done
ls -A | grep -v 'node_modules\|package.json\|pnpm-' | sed 's/^/  left: /'
