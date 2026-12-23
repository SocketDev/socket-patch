#!/bin/bash
# inclws.sh <label> <pnpm-bin> <port> <root|star>: a pnpm 12.15+ workspace (one member that depends on has-flag@4.0.0)
# whose `packages` and other settings sit in the root pnpm-workspace.yaml (root) or in a file that takes every
# setting through `include: {…: "*"}` (star). Scan in $MODE, frozen install in a fresh copy, the undo.
S=${ROWS_HOME:?}; label=$1; PN=$2; PORT=$3; where=$4; MODE=${MODE:-vendored}
d=$S/incl/$label-ws-$where-$MODE; rm -rf $d; mkdir -p $d/proj/apps/a; cd $d/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
printf '{"name":"root","version":"1.0.0","private":true,"packageManager":"pnpm@12.30.1"}\n' > package.json
printf '{"name":"a","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0","ms":"2.1.3"}}\n' > apps/a/package.json
BODY=${BODY:-'packages:\n  - apps/*\n'}
case $where in
  root) printf "$BODY" > pnpm-workspace.yaml;;
  star) printf 'include:\n  ./pnpm-shared.yaml: "*"\n' > pnpm-workspace.yaml; printf "$BODY" > pnpm-shared.yaml;;
esac
$PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1; echo "unpatched install: exit $?"; grep -m3 'ERR_PNPM\|Each setting\|include' $d/install.log | cut -c1-300
grep -n -A3 '^importers' pnpm-lock.yaml | head -8
mkdir -p $d/orig; cp package.json pnpm-*.yaml $d/orig/
$S/sp-main scan --mode $MODE --yes --json $API > $d/scan.json 2> $d/scan.err; echo "scan --mode $MODE: exit $?"
python3 - $d/scan.json <<'P'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for wv in e.get('warnings',[]): print('  W',wv.get('code'),(wv.get('detail') or '')[:300])
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('  E',ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:400])
P
for f in pnpm-workspace.yaml pnpm-shared.yaml; do [ -e $f ] && { echo "--- $f"; cat $f; }; done
[ $MODE = vendored ] && { $S/sp-main vendor --check --json $API > $d/check.json 2>&1; echo "vendor --check: exit $?"; }
rm -rf $d/f1; mkdir $d/f1; tar cf - --exclude=node_modules . | (cd $d/f1 && tar xf -)
(cd $d/f1 && $PN install --frozen-lockfile --store-dir $d/f1-store --config.virtualStoreType=project > $d/f1.log 2>&1; echo "frozen install after the scan, cold store: exit $?"; grep -m4 'ERR_PNPM\|Each setting\|Ignored build' $d/f1.log | cut -c1-400
 for p in has-flag ms; do f=$(find . -path "*node_modules/$p/index.js" 2>/dev/null | head -1); [ -n "$f" ] && echo "  installed $(echo $f | cut -c1-120): $(head -1 $f | cut -c1-40)"; done
 if [ $MODE = hosted ]; then $S/sp-main vex $API > $d/vex.json 2> $d/vex.err; else $S/sp-main vex --offline > $d/vex.json 2> $d/vex.err; fi; echo "  vex exit $?: $(python3 -c "import json;d=json.load(open('$d/vex.json'));print(sorted((s.get('status'),p.get('@id','')[:40]) for s in d.get('statements',[]) for p in s.get('products',[{}])[:1]))" 2>&1 | cut -c1-300)")
if [ $MODE = vendored ]; then $S/sp-main vendor --revert --yes --json $API > $d/undo.json 2> $d/undo.err; else $S/sp-main rollback --yes --json $API > $d/undo.json 2> $d/undo.err; fi; echo "undo: exit $?"
for f in package.json pnpm-workspace.yaml pnpm-shared.yaml pnpm-lock.yaml; do [ -e $d/orig/$f ] && { cmp -s $f $d/orig/$f && echo "  $f: byte for byte" || { echo "  $f: DIFFERS"; diff $d/orig/$f $f | head -8; }; }; done
