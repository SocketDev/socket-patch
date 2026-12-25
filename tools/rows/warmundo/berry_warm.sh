#!/bin/bash
# usage: berry_warm.sh <label> <y4|y3> <hosted|vendored> <node-modules|pnp|pnpm> <global|local> [rollback|revert|remove]
# The undo over the tree a Yarn berry install made with the patch: the scan, installs, the undo, installs again.
S=${ROWS_HOME:?}; label=$1; yv=$2; mode=$3; linker=$4; cache=$5; undo=${6:-rollback}; PORT=${PORT:-8472}
YB="node $S/tools/node_modules/$yv/bin/yarn.js"
w=$S/berry/$label-$yv-$mode-$linker-$cache-$undo; rm -rf $w; mkdir -p $w/proj $w/home; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 HOME=$w/home YARN_ENABLE_TELEMETRY=0
unset CI
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
cat > package.json <<J
{"name":"app","version":"1.0.0","private":true,"dependencies":{"chalk":"4.1.2","ms":"^2.1.3"}}
J
cat > .yarnrc.yml <<Y
nodeLinker: $linker
enableGlobalCache: $([ $cache = global ] && echo true || echo false)
unsafeHttpWhitelist: ["127.0.0.1"]
Y
touch yarn.lock
plain() { $YB install "$@"; }; frozen() { $YB install --immutable; }
marks() { $YB node -e '
const fs=require("fs");
const show=(n,f)=>console.log("    "+n.padEnd(15)+" "+fs.readFileSync(f,"utf8").split("\n")[0].slice(0,28));
try{show("ms",require.resolve("ms",{paths:[process.cwd()]}))}catch(e){console.log("    ms              (unresolved) "+e.code)}
try{const c=require.resolve("chalk",{paths:[process.cwd()]});show("supports-color",require.resolve("supports-color",{paths:[c]}))}catch(e){console.log("    supports-color  (unresolved) "+e.code+" "+String(e.message).slice(0,80))}
' 2>&1 | grep -v '^$' | head -4; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -m1 -o 'YN00[0-9][0-9][^┌└]*' <(grep -E 'YN0028|YN0018|YN0001|Done' $w/$tag.log) | head -1 | cut -c1-90)"; marks; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:260])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:300])
"; }
plain > $w/first.log 2>&1 || { tail -5 $w/first.log; exit 1; }
cp yarn.lock $w/lock.orig; cp package.json $w/package.orig
echo "== $label $yv $mode $linker $cache: the tree before"; marks
echo "== scan --mode $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
run install-after-scan plain
run frozen-after-scan frozen
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s yarn.lock $w/lock.orig && echo "  yarn.lock: byte for byte" || { echo "  yarn.lock: DIFFERS"; diff $w/lock.orig yarn.lock | head -8; }
cmp -s package.json $w/package.orig || echo "  package.json: DIFFERS"
marks
run install-after-undo plain
run frozen-after-undo frozen
