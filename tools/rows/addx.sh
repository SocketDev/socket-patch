#!/bin/bash
# usage: addx.sh <label> <port>   env: PKG (has-flag@4.0.0), BINS (sp-main)
# The pnpm row of addsince.sh on one other npm-family project (npm*, yarn1*, berry*, bun* by its label; made as
# seqx.sh expects): a vendored scan of $PKG (a transitive dependency), then the tool's own add of the same release
# as a direct dependency, a frozen install in a fresh copy, `vendor --check`, and each undo (`vendor --revert`,
# `rollback`, `remove`) compared with the same add made to the unpatched project, a frozen install after each.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); YBJS=${YARN_BERRY:-$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js}
label=$1; PORT=$2; PKG=${PKG:-has-flag@4.0.0}; BINS=${BINS:-sp-main}
d=$R/proj/$label; w=$d/addx-$PORT; rm -rf $w; mkdir -p $w/proj $w/ref
for t in proj ref; do (cd $d/proj && tar cf - --exclude=node_modules --exclude=.yarn .) | (cd $w/$t && tar xf -); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="node $YBJS"; [[ $label == berry* ]] && export HAPI_BERRY=$YBJS
add() { case $label in
  npm*) npm install --save-exact --no-audit --no-fund --cache $w/cache $PKG ;;
  yarn1*) yarn add --exact --cache-folder $w/cache $PKG ;;
  berry*) YARN_CACHE_FOLDER=$w/cache YARN_ENABLE_GLOBAL_CACHE=false YARN_ENABLE_IMMUTABLE_INSTALLS=false $YB add --exact $PKG ;;
  bun*) BUN_INSTALL_CACHE_DIR=$w/cache bun add --exact $PKG ;;
  esac; }
install() { case $label in
  npm*) CI=1 npm ci --no-audit --no-fund --cache $1-cache ;;
  yarn1*) CI=1 yarn install --frozen-lockfile --cache-folder $1-cache ;;
  berry*) CI=1 YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable ;;
  bun*) CI=1 BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  esac; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:260])
"; }
left() { echo "    against the unpatched add: $(for f in $(cd $w/ref && find . -maxdepth 1 -type f -not -name '.pnp*' | sort); do cmp -s $w/ref/$f $f && echo -n "$f same; " || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | grep -v '\.git' | tr '\n' ' ')"; }
frozen() { rm -rf $w/fz $w/fz-cache; mkdir $w/fz; (tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz . | (cd $w/fz && tar xf -))
  (cd $w/fz && install $w/fz > $w/fz-$1.log 2>&1; echo "    frozen install: exit $?"; grep -m3 -i 'error\|YN0028\|YN0018\|YN0001\|ENOENT\|lockfile' $w/fz-$1.log | cut -c1-240
   for f2 in $(find node_modules -path "*node_modules/${PKG%@*}/index.js" 2>/dev/null | head -3); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); }
run() { local bin=$1 name=$2; shift 2; $R/$bin "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "   [$bin] $* -> exit $?"; summ $w/$name.json; left; }
python3 $HERE/hapi.py $PORT $w/hapi.log $PKG > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1
echo "== $label: $PKG vendored, then the tool's add of it"
(cd $w/ref && add > $w/ref-add.log 2>&1; echo " the unpatched add: exit $?"; rm -rf node_modules .yarn/cache .yarn/install-state.gz)
cd $w/proj
CI=1 $R/${BINS%% *} scan --mode vendored --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
add > $w/add.log 2>&1; echo " the add: exit $?"; grep -m3 -i 'error' $w/add.log | cut -c1-240; rm -rf node_modules .yarn/cache .yarn/install-state.gz
echo " lines for it: $(grep -c "${PKG%@*}" package.json package-lock.json yarn.lock bun.lock 2>/dev/null | tr '\n' ' ')"
frozen added; run ${BINS%% *} c1 vendor --check
rm -rf $w/at-add; cp -r $w/proj $w/at-add
start() { rm -rf $w/p; cp -r $w/at-add $w/p; cd $w/p; }
for bin in $BINS; do
  echo "== $bin: vendor --revert"; start; run $bin rev-$bin vendor --revert --yes; frozen rev-$bin
  echo "== $bin: rollback"; start; run $bin rb-$bin rollback --yes; frozen rb-$bin
  echo "== $bin: remove"; start; run $bin rm-$bin remove pkg:npm/$PKG --yes; frozen rm-$bin
done
kill $HPID 2>/dev/null
