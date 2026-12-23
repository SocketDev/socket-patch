#!/bin/bash
# inclmore.sh <label> <pnpm-bin> <port> <case>: more pnpm `include` rows around core-js@3.36.0 (hapi.py on <port>).
#   none        no approval anywhere: shows the unpatched install needs the approval
#   remedy      as `included` of incl.sh, then the vendored key added by hand to the included file
#   patch       a `pnpm patch` of the package with patchedDependencies delegated to an included file
#   catalog     the dependency as `catalog:` with `catalog` delegated to an included file (approval in the root file)
S=${ROWS_HOME:?}; label=$1; PN=$2; PORT=$3; what=$4; MODE=${MODE:-vendored}
PKG=core-js; VER=3.36.0
d=$S/incl/$label-$what-$MODE; rm -rf $d; mkdir -p $d/proj; cd $d/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
inst() { $PN install "$@" --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1; echo "unpatched install: exit $?"; grep -m3 'ERR_PNPM\|Each setting\|Ignored build' $d/install.log | cut -c1-300; }
frozen() { rm -rf $d/$1; mkdir $d/$1; (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $d/$1 && tar xf -); (cd $d/$1 && $PN install --frozen-lockfile --store-dir $d/$1-store --config.virtualStoreType=project > $d/$1.log 2>&1; echo "frozen install [$2], cold store: exit $?"; grep -m4 'ERR_PNPM\|Each setting\|Ignored build' $d/$1.log | cut -c1-400; f=$(find node_modules -path "*node_modules/$PKG/index.js" 2>/dev/null | head -1); [ -n "$f" ] && echo "  installed $(echo $f | cut -c1-110): $(head -1 $f | cut -c1-40)"); }
scan() { $S/sp-main scan --mode $MODE --yes --json $API > $d/scan.json 2> $d/scan.err; echo "scan --mode $MODE: exit $?"
python3 - $d/scan.json <<'P'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for wv in e.get('warnings',[]): print('  W',wv.get('code'),(wv.get('detail') or '')[:300])
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('  E',ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:400])
P
}
show() { for f in pnpm-workspace.yaml pnpm-*.yaml; do [ -e $f ] && [ $f != pnpm-lock.yaml ] && { echo "--- $f"; cat $f; }; done | awk '!seen[$0 FILENAME]++' ; }
pj() { printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"pnpm@12.30.1","dependencies":{"%s":"%s"}}\n' "$PKG" "$1" > package.json; }
case $what in
  none) pj $VER; inst;;
  remedy) pj $VER; printf 'include:\n  ./pnpm-builds.yaml: [allowBuilds]\n' > pnpm-workspace.yaml; printf 'allowBuilds:\n  %s: true\n' "$PKG" > pnpm-builds.yaml; inst; scan
    key=$(python3 -c "
import json,sys
e=json.load(open('$d/scan.json'))
import re
t=open('pnpm-workspace.yaml').read()
m=re.search(r\"^  '?(core-js@[^':]+)'?: '?([^'\n]+)'?\", t, re.M)
print('core-js@'+m.group(2))")
    echo "the id pnpm installs: $key"; printf "  '%s': true\n" "$key" >> pnpm-builds.yaml; show; frozen f1 "after the scan and the key added by hand";;
  patch) pj $VER; printf 'include:\n  ./pnpm-patches.yaml: [patchedDependencies]\nallowBuilds:\n  %s: true\n' "$PKG" > pnpm-workspace.yaml; printf 'patchedDependencies: {}\n' > pnpm-patches.yaml; inst
    $PN patch $PKG@$VER --edit-dir $d/edit > $d/patch.log 2>&1; echo "// the project's own patch" >> $d/edit/index.js; $PN patch-commit $d/edit --store-dir $d/store --config.virtualStoreType=project >> $d/patch.log 2>&1; echo "pnpm patch-commit: exit $?"; show; grep -n -m2 'patchedDependencies\|patch_hash' pnpm-lock.yaml
    scan; show; frozen f1 "after the scan";;
  catalog) pj catalog:; printf 'include:\n  ./pnpm-catalog.yaml: [catalog]\nallowBuilds:\n  %s: true\n' "$PKG" > pnpm-workspace.yaml; printf 'catalog:\n  %s: %s\n' "$PKG" "$VER" > pnpm-catalog.yaml; inst; frozen f0 "before the scan"
    scan; show; cat package.json; [ $MODE = vendored ] && { $S/sp-main vendor --check --json $API > $d/check.json 2>&1; echo "vendor --check: exit $?"; }; frozen f1 "after the scan";;
esac
