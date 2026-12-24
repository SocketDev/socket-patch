#!/bin/bash
# usage: withdrawn_warm.sh <label> <pnpm-bin>
# A hosted scan that restores a withdrawn patch's pin, on the machine that
# installed the patch. It runs its own ../hapi.py on $PORT (default 8475):
# first plain, then again with HAPI_WITHDRAWN=<the ms patch>.
S=${ROWS_HOME:?}; HERE=$(cd "$(dirname "$0")" && pwd); T=${ROWS_TOOLS:-$HERE/..}; label=$1; PN=$2; PORT=${PORT:-8475}
d=$S/tar/$label; w=$d/withdrawn; rm -rf $w; mkdir -p $w; cp -a $d/proj $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
STORE="--store-dir $w/store --config.virtualStoreType=project"
serve() { [ -n "$HP" ] && kill $HP 2>/dev/null; env "$@" python3 $T/hapi.py $PORT $w/hapi.log ms@2.1.3 supports-color@7.2.0 > $w/hapi.out 2>&1 & HP=$!; for i in $(seq 1 40); do grep -q supports-color $w/hapi.out 2>/dev/null && break; sleep 0.5; done; }
trap '[ -n "$HP" ] && kill $HP 2>/dev/null' EXIT
marks() { node -e '
const fs=require("fs");
const show=(n,f)=>console.log("    "+n.padEnd(15)+" "+fs.readFileSync(f,"utf8").split("\n")[0].slice(0,28));
try{show("ms",require.resolve("ms",{paths:[process.cwd()]}))}catch(e){console.log("    ms              (unresolved) "+e.code)}
try{const c=require.resolve("chalk",{paths:[process.cwd()]});show("supports-color",require.resolve("supports-color",{paths:[fs.realpathSync(c)]}))}catch(e){console.log("    supports-color  (unresolved) "+e.code)}
'; }
inst() { local tag=$1; shift; $PN install "$@" $STORE > $w/$tag.log 2>&1; echo "  pnpm install $* : exit $?"; marks; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') not in ('applied','downloaded','verified'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:220])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:${WLEN:-200}])
"; }
serve HAPI_X=0
echo "== $label ($($PN --version)): scan --mode hosted, then the clean reinstall it asks for"
$SP scan --mode hosted --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
rm -rf node_modules; inst clean --frozen-lockfile
serve HAPI_WITHDRAWN=a0000000-1111-4111-8111-000000000000
echo "== the ms patch is withdrawn: scan --mode hosted"
$SP scan --mode hosted --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  exit $?"; WLEN=900 summ $w/scan2.json
grep -c 'patch.socket\|127.0.0.1' pnpm-lock.yaml | sed 's/^/  lock lines naming the patch host: /'
inst after-plain
inst after-frozen --frozen-lockfile
if [ -n "$HUMAN" ]; then rm -rf $w/h; cp -a $w/proj $w/h; fi
