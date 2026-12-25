#!/bin/bash
# usage: vlt_warm.sh <label> <hosted|vendored> [rollback|revert]
# The undo over the node_modules a vlt install made with the patch.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8471}
VLT="$S/tools/node_modules/.bin/vlt"
w=$S/vlt/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj $w/home; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 HOME=$w/home XDG_CACHE_HOME=$w/home/cache XDG_CONFIG_HOME=$w/home/config XDG_DATA_HOME=$w/home/data
unset CI
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
cat > package.json <<J
{"name":"app","version":"1.0.0","private":true,"dependencies":{"chalk":"4.1.2","ms":"^2.1.3"}}
J
REG="--registry=https://registry.npmjs.org/"; plain() { $VLT install $REG "$@"; }; frozen() { $VLT install $REG --frozen-lockfile; }
marks() { node -e '
const fs=require("fs");
const show=(n,f)=>console.log("    "+n.padEnd(15)+" "+fs.readFileSync(f,"utf8").split("\n")[0].slice(0,28));
try{show("ms",require.resolve("ms",{paths:[process.cwd()]}))}catch(e){console.log("    ms              (unresolved) "+e.code)}
try{const c=require.resolve("chalk",{paths:[process.cwd()]});show("supports-color",require.resolve("supports-color",{paths:[fs.realpathSync(c)]}))}catch(e){console.log("    supports-color  (unresolved) "+e.code)}
'; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(tail -2 $w/$tag.log | tr '\n' ' ' | cut -c1-120)"; marks; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:300])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:400])
"; }
plain > $w/first.log 2>&1 || { tail -5 $w/first.log; exit 1; }
cp vlt-lock.json $w/lock.orig; cp package.json $w/package.orig
echo "== $label vlt $($VLT --version) $mode: the tree before"; marks
echo "== scan --mode $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
run install-after-scan plain
run frozen-after-scan frozen
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s vlt-lock.json $w/lock.orig && echo "  vlt-lock.json: byte for byte" || { echo "  vlt-lock.json: DIFFERS"; diff $w/lock.orig vlt-lock.json | head -8; }
cmp -s package.json $w/package.orig || echo "  package.json: DIFFERS"
marks
run install-after-undo plain
run frozen-after-undo frozen
