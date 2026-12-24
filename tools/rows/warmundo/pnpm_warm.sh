#!/bin/bash
# usage: pnpm_warm.sh <label> <pnpm-bin> <hosted|vendored> [undo: rollback|remove|revert]
# After `../pnpm/mk.sh <label> <pnpm> <ws>` and a running `../hapi.py` on $PORT
# (ms@2.1.3 supports-color@7.2.0): the scan, an install over the SAME
# node_modules, the undo, then installs over the same node_modules again.
# Prints the first line of each patched file after every step.
S=${ROWS_HOME:?}; label=$1; PN=$2; mode=$3; undo=${4:-rollback}; PORT=${PORT:-8471}
d=$S/tar/$label; w=$d/warm-$mode-$undo; rm -rf $w; mkdir -p $w; cp -a $d/proj $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
STORE="--store-dir $d/store --config.virtualStoreType=project"
marks() { node -e '
const fs=require("fs"),path=require("path");
const show=(n,f)=>console.log("    "+n.padEnd(15)+" "+fs.readFileSync(f,"utf8").split("\n")[0].slice(0,28)+"   <- "+path.relative(process.cwd(),fs.realpathSync(f)).replace(/a000000[01]-1111-4111-8111-0+[01]/,"<uuid>").slice(0,90));
try{show("ms",require.resolve("ms",{paths:[process.cwd()]}))}catch(e){console.log("    ms              (unresolved) "+e.code)}
try{const c=require.resolve("chalk",{paths:[process.cwd()]});show("supports-color",require.resolve("supports-color",{paths:[fs.realpathSync(c)]}))}catch(e){console.log("    supports-color  (unresolved) "+e.code)}
'; }
inst() { # inst <tag> <args...>
  local tag=$1; shift; $PN install "$@" $STORE > $w/$tag.log 2>&1; echo "  pnpm install $* : exit $? $(grep -m1 -o 'Already up to date\|Lockfile is up to date[^.]*\|ERR_PNPM[A-Z_]*' $w/$tag.log | head -1)"; marks; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') not in ('applied','downloaded','verified','rolledBack','removed'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:200])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:330])
"; }
echo "== $label $mode ($($PN --version)): the tree before"; marks
echo "== scan --mode $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
inst after-scan-plain
inst after-scan-frozen --frozen-lockfile
if [ -n "$CLEAN" ]; then echo "== the clean reinstall the scan asks for (no node_modules, an empty store)"; rm -rf node_modules; STORE="--store-dir $w/store --config.virtualStoreType=project"; inst after-scan-clean --frozen-lockfile; fi
cp -a $w/proj $w/proj-patched
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:npm/ms@2.1.3 --yes --json $API > $w/undo0.json 2> $w/undo0.err; echo "  first remove: exit $?"; summ $w/undo0.json; $SP remove pkg:npm/supports-color@7.2.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do [ -e $d/orig/$f ] || continue; cmp -s $f $d/orig/$f && echo "  $f: byte for byte" || echo "  $f: DIFFERS"; done
marks
inst after-undo-plain
inst after-undo-frozen --frozen-lockfile
if [ -n "$HUMAN" ]; then rm -rf $w/h; cp -a $w/proj-patched $w/h; (cd $w/h && case $undo in rollback) $SP rollback --yes $API;; remove) $SP remove pkg:npm/ms@2.1.3 --yes $API; $SP remove pkg:npm/supports-color@7.2.0 --yes $API;; revert) $SP vendor --revert --yes $API;; esac 2>&1 | sed 's/^/  human| /' | cut -c1-400); fi
echo "== remedies, each on the tree the undo left"
inst after-undo-force --force
if [ -n "$CLEAN" ]; then rm -rf node_modules; inst after-undo-clean --frozen-lockfile; fi
