#!/bin/bash
# usage: deprow.sh <tool> <mode> <port> <deps-json> [marker]
#   tool: npm | pnpm | bun | yarn1 | berry      mode: hosted | vendored
#   deps-json: merged into the patched package.json's dependencies (null drops one), e.g. '{"ms":"2.1.3"}'
#   env: ROWS_HOME (holds sp-main and tools/ with @yarnpkg/cli-dist; the stand-in is ../hapi.py), ROOTDEPS (the project's
#        dependencies, default {"is-odd":"3.0.1"}), PKG (the patched release, default is-odd@3.0.1),
#        PRELOCK (a command run in the project after the tool locked it and before the scan, e.g. one that
#        strips the lock's integrity lines)
# One project locked by the real tool, a patch of PKG whose package.json declares other dependencies than
# the registry's: the scan, a frozen install in a fresh copy with an empty cache, `require` of the patched
# package, a plain install, vex, the undo against the pre-scan files, a frozen install of the undone state.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); tool=$1; MODE=$2; PORT=$3; DEPS=$4; MARK=${5:-/* socket-patched */}
PKG=${PKG:-is-odd@3.0.1}; NAME=${PKG%@*}; ROOTDEPS=${ROOTDEPS:-'{"is-odd":"3.0.1"}'}
YBJS=$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js; YB="node $YBJS"
w=$R/dep/$tool-$MODE-$PORT; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
SP=$R/sp-main; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
echo "{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true,\"license\":\"MIT\",\"dependencies\":$ROOTDEPS}" > package.json
plain() { case $tool in
  npm) npm install --no-audit --no-fund --cache $1-cache ;;
  pnpm) CI=1 pnpm install --no-frozen-lockfile --store-dir $1-store --config.virtualStoreType=project ;;
  bun) BUN_INSTALL_CACHE_DIR=$1-cache bun install ;;
  yarn1) yarn install --cache-folder $1-cache ;;
  berry) (unset CI; YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false YARN_ENABLE_IMMUTABLE_INSTALLS=false $YB install) ;;
  esac; }
frozen() { case $tool in
  npm) npm ci --no-audit --no-fund --cache $1-cache ;;
  pnpm) CI=1 pnpm install --frozen-lockfile --store-dir $1-store --config.virtualStoreType=project ;;
  bun) BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  yarn1) yarn install --frozen-lockfile --cache-folder $1-cache ;;
  berry) (unset CI; YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable) ;;
  esac; }
[ $tool = berry ] && printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml && : > yarn.lock
plain $w/first > $w/first.log 2>&1 || { echo "first install failed"; tail -5 $w/first.log; exit 1; }
[ -n "$PRELOCK" ] && eval "$PRELOCK"
LOCKS="package-lock.json pnpm-lock.yaml bun.lock yarn.lock package.json pnpm-workspace.yaml .yarnrc.yml .npmrc"
mkdir -p $w/orig; for f in $LOCKS; do [ -e $f ] && cp $f $w/orig/; done
[ $tool = berry ] && export HAPI_BERRY=$YBJS
HAPI_DEPS="$DEPS" HAPI_MARKER="$MARK" python3 $HERE/../hapi.py $PORT $w/hapi.log $PKG > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:300])
for wn in e.get('warnings',[]) or []: print('    W', wn.get('code'), (wn.get('detail') or wn.get('message') or '')[:300])
"; }
load() { (cd $1 && node -e "require('$NAME'); console.log('loads')" 2>&1 | grep -m1 -E 'loads|Cannot find module|Error' | cut -c1-120; f=$(find node_modules -path "*node_modules/$NAME/index.js" | head -1); echo "    $NAME/index.js line 1: $(head -1 $f | cut -c1-60)"; echo "    $NAME/package.json dependencies: $(node -e "console.log(JSON.stringify(require(process.argv[1]).dependencies||{}))" $PWD/$(dirname $f)/package.json)"; echo "    installed: $(find node_modules -maxdepth 4 -name package.json -path '*node_modules/*' -not -path '*/.bin/*' | sed -E 's#.*node_modules/((@[^/]+/)?[^/]+)/package.json#\1#' | sort -u | tr '\n' ' ')"); }
fresh() { local f=$w/$1; rm -rf $f; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz --exclude=.git .) | (cd $f && tar xf -)
  (cd $f && $2 $w/$1 > $w/$1.log 2>&1; echo "  $2 install [$1]: exit $?"; grep -m3 -i 'ERR_PNPM\|error\|YN0028\|YN0018' $w/$1.log | cut -c1-220)
  echo "   require: $(load $f)"
  for l in package-lock.json pnpm-lock.yaml bun.lock yarn.lock; do [ -e $f/$l ] && { cmp -s $f/$l $w/proj/$l && echo "   $l unchanged by the install" || { echo "   $l CHANGED by the install:"; diff $w/proj/$l $f/$l | head -14 | sed 's/^/      /'; }; }; done; }
echo "== $tool $MODE: patch of $PKG sets dependencies $DEPS"
echo " before the scan: require: $(load $w/proj | head -1)"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
echo " changed by the scan: $(for f in $LOCKS; do [ -e $f ] && { cmp -s $f $w/orig/$f || echo -n "$f "; }; done) $(ls -A | grep -v -E 'node_modules|package.json|lock|^\.yarn|pnpm-workspace' | tr '\n' ' ')"
fresh frozen1 frozen
fresh plain1 plain
if [ $MODE = hosted ]; then (cd $w/frozen1 && $SP vex $API > $w/vex.json 2> $w/vex.err; echo " vex (after the frozen install) exit $?: $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no doc')") $(grep -v 'api-token\|Got: tok' $w/vex.err | head -2 | cut -c1-200)"); fi
if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/check.json 2>&1; echo " vendor --check exit $?"; UNDO="vendor --revert"; else UNDO=rollback; fi
$SP $UNDO --yes --json $API > $w/u1.json 2>$w/u1.err; echo " $UNDO exit $?"; summ $w/u1.json
for f in $LOCKS; do [ -e $w/orig/$f ] && { cmp -s $f $w/orig/$f && echo "  $f: byte for byte" || { echo "  $f: DIFFERS"; diff $w/orig/$f $f | head -10 | sed 's/^/      /'; }; }; done
fresh undone frozen
kill $HPID 2>/dev/null; wait $HPID 2>/dev/null
