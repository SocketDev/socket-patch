#!/bin/bash
# usage: js_warm.sh <label> <npm|yarn1|bun> <hosted|vendored> [rollback|revert]
# The same question as pnpm_warm.sh for the other npm-family tools: the scan,
# an install over the same node_modules, the undo, installs over it again.
S=${ROWS_HOME:?}; label=$1; tool=$2; mode=$3; undo=${4:-rollback}; PORT=${PORT:-8471}
w=$S/js/$label-$tool-$mode-$undo${BUNLINKER:+-$BUNLINKER}; rm -rf $w; mkdir -p $w/proj $w/cache; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
[ -n "$BUNLINKER" ] && printf "[install]\nlinker = \"%s\"\n" "$BUNLINKER" > bunfig.toml
cat > package.json <<'J'
{"name":"app","version":"1.0.0","private":true,"dependencies":{"chalk":"4.1.2","ms":"^2.1.3"}}
J
case $tool in
  npm)   plain() { npm install --no-audit --no-fund --cache $w/cache "$@"; }; frozen() { npm ci --no-audit --no-fund --cache $w/cache; }; lock=package-lock.json;;
  yarn1) plain() { yarn install --cache-folder $w/cache --non-interactive "$@"; }; frozen() { yarn install --cache-folder $w/cache --non-interactive --frozen-lockfile; }; lock=yarn.lock;;
  bun)   export BUN_INSTALL_CACHE_DIR=$w/cache; plain() { bun install "$@"; }; frozen() { bun install --frozen-lockfile; }; lock=bun.lock;;
esac
marks() { node -e '
const fs=require("fs"),path=require("path");
const show=(n,f)=>console.log("    "+n.padEnd(15)+" "+fs.readFileSync(f,"utf8").split("\n")[0].slice(0,28));
try{show("ms",require.resolve("ms",{paths:[process.cwd()]}))}catch(e){console.log("    ms              (unresolved) "+e.code)}
try{const c=require.resolve("chalk",{paths:[process.cwd()]});show("supports-color",require.resolve("supports-color",{paths:[fs.realpathSync(c)]}))}catch(e){console.log("    supports-color  (unresolved) "+e.code)}
'; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -m1 -i -o 'up to date[^,]*\|Already up-to-date\|no changes\|[0-9]* packages\? installed\|added [0-9]* package[s]*\|changed [0-9]* package[s]*' $w/$tag.log | head -1)"; marks; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:200])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:300])
"; }
plain > $w/first.log 2>&1 || { tail -5 $w/first.log; exit 1; }
cp $lock $w/lock.orig; cp package.json $w/package.orig
echo "== $label $tool $mode: the tree before"; marks
echo "== scan --mode $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
run install-after-scan plain
run frozen-after-scan frozen
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s $lock $w/lock.orig && echo "  $lock: byte for byte" || echo "  $lock: DIFFERS"
marks
run install-after-undo plain
if [ $tool != npm ]; then run frozen-after-undo frozen; fi
