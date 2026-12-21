#!/bin/bash
# usage: peerrow.sh <label> <pnpm> <vendored|hosted|agent> <tag>   (PORT; MARK="pkg pkg")
S=${ROWS_HOME:?}; label=$1; PN=$2; mode=$3; tag=${4:-x}; PORT=${PORT:-8471}; MARK=${MARK:-"use-sync-external-store react"}
d=$S/tar/$label; w=$d/$mode-$tag; rm -rf $w; mkdir -p $w; cp -r $d/proj $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
lock=pnpm-lock.yaml
FILES="package.json pnpm-workspace.yaml $lock packages/a/package.json packages/b/package.json"
markers() { for p in $MARK; do for f2 in $(find . -path "*node_modules/$p/index.js" -not -path './node_modules/.pnpm/node_modules/*' 2>/dev/null | sort); do echo "    $f2 -> $(readlink -f $f2 | sed "s|.*/.pnpm/||"): $(head -1 $f2 | cut -c1-30)"; done; done; }
fresh() { local f=$w/$1; rm -rf $f $w/$1-store; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules --exclude=.git .) | (cd $f && tar xf -)
  (cd $f && $PN install --frozen-lockfile --store-dir $w/$1-store --config.virtualStoreType=project > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?"; grep -m4 'ERR_PNPM\|WARN' $w/$1.log | cut -c1-400; markers) }
relock() { cp $lock $w/before-relock; $PN install --lockfile-only --store-dir $d/store --config.virtualStoreType=project > $w/relock.log 2>&1; echo "  relock exit $? changed: $(cmp -s $lock $w/before-relock && echo no || echo YES)"; cmp -s $lock $w/before-relock || diff $w/before-relock $lock | head -30; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:260])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:300])
if e.get('error'): print('    E',e['error'])
"; }
echo "== $label $mode ($tag): scan"
$SP scan --mode $mode --yes --json $API > $w/scan1.json 2> $w/scan1.err; echo "  exit $?"; summ $w/scan1.json
git -c core.safecrlf=false diff --no-index $d/orig/$lock $lock > $w/lock.diff; echo "  lock diff lines: $(grep -c '^[+-][^+-]' $w/lock.diff)"
if [ $mode = agent ]; then echo "  in place:"; markers; else fresh fresh1; relock; fi
echo "== second scan"; for f in $FILES; do mkdir -p $w/s1/$(dirname $f); cp $f $w/s1/$f; done
$SP scan --mode $mode --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  exit $?"; summ $w/scan2.json
for f in $FILES; do cmp -s $f $w/s1/$f || echo "  second scan CHANGED $f"; done
if [ $mode = vendored ]; then $SP vendor --check --json $API > $w/check.json 2>&1; echo "  vendor --check exit $?"; fi
if [ $mode = hosted ]; then (cd $w/fresh1 && $SP vex $API > $w/vex.json 2> $w/vex.err); elif [ $mode = vendored ]; then (cd $w/fresh1 && $SP vex --offline > $w/vex.json 2> $w/vex.err); else $SP vex --offline > $w/vex.json 2> $w/vex.err; fi; echo "  vex exit $? statements: $(python3 -c "import json;d=json.load(open('$w/vex.json'));print(sorted((s.get('status'),p.get('@id','')[:60]) for s in d.get('statements',[]) for p in s.get('products',[{}])[:1]))" 2>&1 | cut -c1-400)"; grep -v '^$' $w/vex.err | head -6 | cut -c1-300 | sed 's/^/    vex: /'
echo "== undo"
if [ $mode = vendored ]; then $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; else $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err; fi; echo "  exit $?"; summ $w/undo.json
for f in $FILES; do cmp -s $f $d/orig/$f && echo "  $f: byte for byte" || { echo "  $f: DIFFERS"; diff $d/orig/$f $f | head -12; }; done
if [ $mode = agent ]; then echo "  after undo:"; markers; fi
ls -A | grep -v 'node_modules\|package.json\|pnpm-\|packages' | sed 's/^/  left: /'
