#!/bin/bash
# usage: rows.sh <label> <hosted|vendored> <noop|pin|ext>
#   env: ROWS_HOME (holds sp-main and hapi.py), PORT (8487)
# A pnpm project with a `.pnpmfile.cjs` readPackage hook, which pnpm records in the lock as
# `pnpmfileChecksum`. hapi.py offers a patch of ms@2.1.3.
#   noop: ms@2.1.3 is a direct dependency; the hook touches another package (adds a field to debug).
#   pin:  the project depends on debug@4.3.4 alone (which asks for ms@2.1.2); the hook rewrites that
#         to ms 2.1.3, as a project does that pins a transitive dependency through its pnpmfile.
#   ext:  the same pin, written as `^2.1.3`, a range the hook widens.
# Every check reads the copy debug (or the project) resolves, after a frozen install into an empty
# node_modules, after a plain install, and after `pnpm dedupe`, which resolves the project again.
S=${ROWS_HOME:?}; label=$1; mode=$2; shape=$3; PORT=${PORT:-8487}
w=$S/pnpmfile/$label-$mode-$shape; rm -rf $w; mkdir -p $w/A $w/home $w/store
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 HOME=$w/home NO_PROXY=127.0.0.1,localhost \
  npm_config_store_dir=$w/store CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
python3 $S/hapi.py $PORT $w/hapi.log ms@2.1.3 > $w/hapi.out 2>&1 & hpid=$!
trap 'kill $hpid 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done
cd $w/A
case $shape in
  noop) printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3","debug":"4.3.4"}}\n' > package.json
        printf 'module.exports = { hooks: { readPackage(pkg) { if (pkg.name === "debug") { pkg.peerDependenciesMeta = { "supports-color": { optional: true } }; } return pkg; } } };\n' > .pnpmfile.cjs;;
  pin)  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"debug":"4.3.4"}}\n' > package.json
        printf 'module.exports = { hooks: { readPackage(pkg) { if (pkg.name === "debug" && pkg.dependencies && pkg.dependencies.ms) { pkg.dependencies.ms = "2.1.3"; } return pkg; } } };\n' > .pnpmfile.cjs;;
  ext)  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"debug":"4.3.4"}}\n' > package.json
        printf 'module.exports = { hooks: { readPackage(pkg) { if (pkg.name === "debug" && pkg.dependencies && pkg.dependencies.ms) { pkg.dependencies.ms = "^2.1.3"; } return pkg; } } };\n' > .pnpmfile.cjs;;
esac
printf 'node_modules\n' > .gitignore
pnpm install > $w/mk.log 2>&1; echo "== $label: pnpm $(pnpm --version), a .pnpmfile.cjs ($shape), $mode; first install: exit $?"
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init; cp pnpm-lock.yaml $w/orig.lock
echo "    lock: $(grep -n 'pnpmfileChecksum\|^  ms@\|ms: ' pnpm-lock.yaml | tr '\n' ' ' | cut -c1-300)"
copy() { node -e '
const path=require("path"),fs=require("fs");let from=process.cwd();
try{ if(process.argv[1]!=="noop") from=path.dirname(require.resolve("debug/package.json")); const f=require.resolve("ms",{paths:[from]}); const v=require(path.join(path.dirname(f),"package.json")).version; const h=fs.readFileSync(f,"utf8").split("\n")[0]; console.log("ms "+v+": "+(/socket-patched/.test(h)?"PATCHED":"upstream")); }catch(e){ console.log("ms: NOT RESOLVED "+e.code); }' $shape; }
inst() { # inst <what> <command...>
  local what=$1; shift; "$@" > $w/inst.log 2>&1; local rc=$?
  printf '    %-46s exit %s  %s  lock: %s %s\n' "$what" $rc "$(copy)" "$(cmp -s pnpm-lock.yaml $w/last.lock && echo unchanged || echo CHANGED)" "$([ $rc -ne 0 ] && grep -m2 'ERR_\|WARN' $w/inst.log | tr '\n' ' ' | cut -c1-260)"; cp pnpm-lock.yaml $w/last.lock; }
frozen() { rm -rf node_modules; inst "$1" pnpm install --frozen-lockfile; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded'}), sorted({wv.get('code') for wv in e.get('warnings',[])}), e.get('error') or '', (e.get('redirect') or {}).get('rewrittenFiles') or '')
for wv in e.get('warnings',[]): print('      warning', wv.get('code'), '|', (wv.get('detail') or wv.get('message') or '')[:500])
"; }
cp pnpm-lock.yaml $w/last.lock
frozen "before the scan, frozen"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan --mode $mode: exit $?"; summ $w/scan.json
echo "    git status: $(git status --porcelain | tr '\n' ';' | cut -c1-300)"
echo "    lock: $(grep -n 'pnpmfileChecksum\|^  ms@\|ms: \|tarball' pnpm-lock.yaml | tr '\n' ' ' | cut -c1-420)"
cp pnpm-lock.yaml $w/last.lock; cp pnpm-lock.yaml $w/scanned.lock
frozen "after the scan, frozen"
inst "a plain install" pnpm install --no-frozen-lockfile
inst "pnpm dedupe (resolves again)" pnpm dedupe
cmp -s pnpm-lock.yaml $w/scanned.lock && echo "    the lock is the scan's, byte for byte" || { echo "    the lock DIFFERS from the scan's:"; diff $w/scanned.lock pnpm-lock.yaml | head -20 | sed 's/^/      /'; }
frozen "after the dedupe, frozen"
$SP vex --json $API --output $w/vex.json > $w/vex.out 2> $w/vex.err; echo "  vex: exit $? $(python3 -c "
import json
try:
    d=json.load(open('$w/vex.json')); print([ (s.get('status'), [p.get('@id','')[:30] for sp in s.get('products',[]) for p in sp.get('subcomponents',[])]) for s in d.get('statements',[])])
except Exception as x: print('no document')
" 2>&1) $(grep -o '"code": *"[a-z_]*"' $w/vex.out | sort -u | tr '\n' ' ')"; rm -f $w/vex.json
case $mode in hosted) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;; vendored) $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;; esac
echo "  the undo: exit $?"; summ $w/undo.json; cmp -s pnpm-lock.yaml $w/orig.lock && echo "    pnpm-lock.yaml: byte for byte" || { echo "    pnpm-lock.yaml: DIFFERS from the original"; diff $w/orig.lock pnpm-lock.yaml | head -12 | sed 's/^/      /'; }
echo "    git status: $(git status --porcelain | tr '\n' ';' | cut -c1-300)"
cp pnpm-lock.yaml $w/last.lock
frozen "after the undo, frozen"
inst "a plain install" pnpm install --no-frozen-lockfile
