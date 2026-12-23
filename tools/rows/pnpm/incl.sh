#!/bin/bash
# incl.sh <label> <pnpm-bin> <port> <root|included|star>: a pnpm 12.15+ project whose build
# approval (allowBuilds) for a dependency with an install script sits in the root
# pnpm-workspace.yaml (root), in a file the root delegates the setting to with
# `include` (included), or in a file that takes every setting (`"*"`, star).
# Vendored scan, then a frozen install in a fresh copy with a cold store.
# Needs ROWS_HOME (holds sp-main) and a running hapi.py on <port> serving $PKG.
S=${ROWS_HOME:?}; label=$1; PN=$2; PORT=$3; where=$4
PKG=${PKG:-core-js}; VER=${VER:-3.36.0}; PM=${PM:-pnpm@12.30.1}; MODE=${MODE:-vendored}
d=$S/incl/$label-$where-$MODE; rm -rf $d; mkdir -p $d/proj; cd $d/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"%s","dependencies":{"%s":"%s"}}\n' "$PM" "$PKG" "$VER" > package.json
case $where in
  root) printf 'allowBuilds:\n  %s: true\n' "$PKG" > pnpm-workspace.yaml;;
  included) printf 'include:\n  ./pnpm-builds.yaml: [allowBuilds]\n' > pnpm-workspace.yaml; printf 'allowBuilds:\n  %s: true\n' "$PKG" > pnpm-builds.yaml;;
  star) printf 'include:\n  ./pnpm-shared.yaml: "*"\n' > pnpm-workspace.yaml; printf 'allowBuilds:\n  %s: true\n' "$PKG" > pnpm-shared.yaml;;
esac
$PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1; echo "unpatched install: exit $?"; grep -m3 'ERR_PNPM\|Each setting' $d/install.log | cut -c1-300
mkdir -p $d/orig; cp package.json pnpm-*.yaml $d/orig/
(cd $d/proj && rm -rf $d/f0 && mkdir $d/f0 && tar cf - --exclude=node_modules . | (cd $d/f0 && tar xf -) && cd $d/f0 && $PN install --frozen-lockfile --store-dir $d/f0-store --config.virtualStoreType=project > $d/f0.log 2>&1; echo "unpatched frozen install, cold store: exit $?"; grep -m3 'ERR_PNPM\|Each setting' $d/f0.log | cut -c1-300)
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
$S/sp-main scan --mode $MODE --yes --json $API > $d/scan.json 2> $d/scan.err; echo "scan --mode $MODE: exit $?"
python3 - $d/scan.json <<'P'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for wv in e.get('warnings',[]): print('  W',wv.get('code'),(wv.get('detail') or '')[:400])
for ev in e.get('events',[]):
    if ev.get('errorCode'): print('  E',ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:300])
P
for f in pnpm-workspace.yaml pnpm-builds.yaml pnpm-shared.yaml; do [ -e $f ] && { echo "--- $f"; cat $f; }; done
if [ $MODE = vendored ]; then $S/sp-main vendor --check --json $API > $d/check.json 2>&1; echo "vendor --check: exit $?"; fi
rm -rf $d/f1; mkdir $d/f1; tar cf - --exclude=node_modules . | (cd $d/f1 && tar xf -); cd $d/f1
$PN install --frozen-lockfile --store-dir $d/f1-store --config.virtualStoreType=project > $d/f1.log 2>&1; echo "frozen install after the scan, cold store: exit $?"; grep -m4 'ERR_PNPM\|Each setting\|Ignored build\|WARN' $d/f1.log | cut -c1-400
f=$(find node_modules -path "*node_modules/$PKG/index.js" 2>/dev/null | head -1); [ -n "$f" ] && echo "installed $f: $(head -1 $f | cut -c1-40)"
