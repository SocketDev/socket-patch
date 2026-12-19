#!/bin/bash
# usage: moverow.sh <label> <port>   env: PKG (minimist), FROM (1.2.5), TO (1.2.8), PATCHED ("$PKG@$FROM $PKG@$TO"),
#        DECL (the declared spec before the move; $FROM), YARN_BERRY (yarn.js), PNPM (pnpm), VLT_JS (vlt.js),
#        KEEP=1 (leave hapi.py up)
# #2984's rule on one npm-family project (npm*, pnpm*, yarn1*, berry*, bun*, vlt* by its label; bunb*: Bun with a
# binary bun.lockb): a vendored package
# moves to another release that has its own patch. The project declares $PKG@$DECL and is locked by the real
# tool; a vendored scan of $FROM; the tool's own add of $TO; a frozen install in a fresh copy; `vendor --check`;
# the `scan --mode vendored --prune` the check names, twice, with the check after each; then, each from a copy
# of that state: `remove <old purl>`, `rollback <old purl>`, and a full `vendor --revert` followed by the prune
# and the check again. After each step the ledger's entries and the uuid directories on disk are printed.
# PATCHED="$PKG@$FROM" is the control: the new release has no patch, and the prune retires the old entry (#1155).
# ROWS_HOME holds sp-main (the built CLI); the project is made under $ROWS_HOME/move/<label>-<port>.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); YBJS=${YARN_BERRY:-$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js}
label=$1; PORT=$2; PKG=${PKG:-minimist}; FROM=${FROM:-1.2.5}; TO=${TO:-1.2.8}; PATCHED=${PATCHED:-"$PKG@$FROM $PKG@$TO"}
DECL=${DECL:-$FROM}; PN=${PNPM:-pnpm}; SP=$R/sp-main; VLT="node ${VLT_JS:-$R/tools/node_modules/vlt/vlt.js}"
VREG="--registry=https://registry.npmjs.org/"   # registry.vlt.io is not reachable from the sandbox
w=$R/move/$label-$PORT; rm -rf $w; mkdir -p $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1; [[ $label == vlt* ]] && export XDG_CACHE_HOME=$w/xdg-cache
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="node $YBJS"; [[ $label == berry* ]] && export HAPI_BERRY=$YBJS
first() { case $label in
  npm*) npm install --no-audit --no-fund --cache $w/cache ;;
  pnpm*) CI=1 $PN install --store-dir $w/store ;;
  yarn1*) yarn install --cache-folder $w/cache ;;
  berry*) YARN_CACHE_FOLDER=$w/cache YARN_ENABLE_GLOBAL_CACHE=false YARN_ENABLE_IMMUTABLE_INSTALLS=false $YB install ;;
  bun*) BUN_INSTALL_CACHE_DIR=$w/cache bun install ;;
  vlt*) $VLT install $VREG ;;
  esac; }
add() { case $label in
  npm*) npm install --save-exact --no-audit --no-fund --cache $w/cache $PKG@$TO ;;
  pnpm*) CI=1 $PN add --save-exact --store-dir $w/store $PKG@$TO ;;
  yarn1*) yarn add --exact --cache-folder $w/cache $PKG@$TO ;;
  berry*) YARN_CACHE_FOLDER=$w/cache YARN_ENABLE_GLOBAL_CACHE=false YARN_ENABLE_IMMUTABLE_INSTALLS=false $YB add --exact $PKG@$TO ;;
  bun*) BUN_INSTALL_CACHE_DIR=$w/cache bun add --exact $PKG@$TO ;;
  vlt*) $VLT install $PKG@$TO $VREG ;;
  esac; }
install() { case $label in
  npm*) CI=1 npm ci --no-audit --no-fund --cache $1-cache ;;
  pnpm*) CI=1 $PN install --frozen-lockfile --store-dir $1-store ;;
  yarn1*) CI=1 yarn install --frozen-lockfile --cache-folder $1-cache ;;
  berry*) CI=1 YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable ;;
  bun*) CI=1 BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  vlt*) XDG_CACHE_HOME=$1-cache $VLT install --frozen-lockfile $VREG ;;
  esac; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('      not json:', open('$1').read()[:400].replace('\n',' | ')); sys.exit()
gc=e.get('gc') or {}
print('      status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, ('gc '+json.dumps(gc)[:200]) if gc else '')
seen=set()
for ev in e.get('events',[]):
    if ev.get('errorCode') in ('vendor_prebuilt_downloaded','vendor_check_ok'): continue
    t=(ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or ev.get('message') or '')[:300])
    if t in seen: continue
    seen.add(t); print('       ',*t)
for wn in e.get('warnings',[]) or []:
    print('        W',wn.get('code'),(wn.get('message') or wn.get('detail') or '')[:300])
"; }
state() { python3 -c "
import json,os
try: s=json.load(open('.socket/vendor/state.json'))['entries']
except Exception: s={}
print('      ledger:', ', '.join('%s -> %s' % (p.split('/')[-1], e['uuid'][:8]) for p,e in s.items()) or 'none',
      '| on disk:', ' '.join(sorted(d[:8] for d in os.listdir('.socket/vendor/npm'))) if os.path.isdir('.socket/vendor/npm') else 'no .socket/vendor/npm',
      '| wired:', ' '.join(sorted({l.split('.socket/vendor/npm/')[1][:8] for f in ('package.json','package-lock.json','yarn.lock','bun.lock','pnpm-lock.yaml','pnpm-workspace.yaml','vlt-lock.json','vlt.json','bun.lockb') if os.path.exists(f) for l in open(f,errors='ignore') if '.socket/vendor/npm/' in l})) or 'nothing')"; }
frozen() { rm -rf $w/fz $w/fz-cache $w/fz-store; mkdir $w/fz; (tar cf - --exclude=./node_modules --exclude=./.yarn/cache --exclude=./.yarn/install-state.gz . | (cd $w/fz && tar xf -))
  (cd $w/fz && install $w/fz > $w/fz-$1.log 2>&1; echo "      frozen install: exit $?  $(grep -m2 -i 'error\|YN0028\|YN0018\|YN0001\|ENOENT' $w/fz-$1.log | cut -c1-200 | tr '\n' ' ')"
   echo "      loads: $(node -p "require('$PKG/package.json').version + ' ' + require('fs').readFileSync(require.resolve('$PKG'),'utf8').split('\n')[0].slice(0,24)" 2>&1 | tail -1)"); }
run() { local name=$1; shift; CI=1 $SP "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "    $* -> exit $?"; summ $w/$name.json; state; }
python3 $HERE/../hapi.py $PORT $w/hapi.log $PATCHED > $w/hapi.out 2>&1 & HPID=$!
[ -z "$KEEP" ] && trap 'kill $HPID 2>/dev/null' EXIT
n=$(echo $PATCHED | wc -w); for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge $n ] && break; sleep 0.5; done; sleep 1
cd $w/proj
echo "{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true,\"dependencies\":{\"$PKG\":\"$DECL\"}}" > package.json
case $label in
  berry*) printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; : > yarn.lock ;;
  bunb*) printf '[install]\nsaveTextLockfile = false\n' > bunfig.toml ;;   # Bun 1.4 then writes bun.lockb
esac
first > $w/first.log 2>&1; echo "== $label: $PKG@$FROM vendored, then the tool's add of $PKG@$TO; patches on offer: $PATCHED   (first install exit $?)"
run s1 scan --mode vendored --yes
add > $w/add.log 2>&1; echo "    the add of $PKG@$TO: exit $?  $(grep -m2 -i 'error' $w/add.log | cut -c1-200)"; state
frozen added
run c1 vendor --check
run s2 scan --mode vendored --prune --yes
frozen rescanned
run c2 vendor --check
run s3 scan --mode vendored --prune --yes
run c3 vendor --check
cd $w; for u in remove rollback revert; do rm -rf $w/$u; mkdir $w/$u; (cd $w/proj && tar cf - --exclude=./node_modules .) | (cd $w/$u && tar xf -); done
echo "  -- each undo from a copy of that state"
(cd $w/remove && run u-remove remove pkg:npm/$PKG@$FROM --yes && run u-remove-c vendor --check)
(cd $w/rollback && run u-rollback rollback pkg:npm/$PKG@$FROM --yes && run u-rollback-c vendor --check)
(cd $w/revert && run u-revert vendor --revert --yes && run u-revert-s scan --mode vendored --prune --yes && run u-revert-c vendor --check)
