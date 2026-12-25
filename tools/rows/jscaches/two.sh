#!/bin/bash
# usage: two.sh <label> <npm|pnpm|yarn1|berry> <hosted|vendored>
#   env: ROWS_HOME (holds sp-main and hapi.py), PORT (8477), BERRY_JS (the yarn.js of npm i @yarnpkg/cli-dist)
# Two projects (A, B) that lock ms@2.1.3 and share the tool's cache at its default settings. B is never
# scanned. Every check is a frozen install into an empty node_modules, so only the lock and the cache
# decide which build lands. The script starts hapi.py itself, and again with HAPI_SEED=1 for a newer patch.
S=${ROWS_HOME:?}; label=$1; tool=$2; mode=$3; PORT=${PORT:-8477}
w=$S/jscaches/$label-$tool-$mode; rm -rf $w; mkdir -p $w/A $w/B $w/home $w/cache
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 HOME=$w/home NO_PROXY=127.0.0.1,localhost \
  npm_config_cache=$w/cache/npm npm_config_store_dir=$w/cache/pnpm-store YARN_CACHE_FOLDER=$w/cache/yarn1
unset CI
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="env YARN_GLOBAL_FOLDER=$w/cache/berry YARN_ENABLE_TELEMETRY=0 node ${BERRY_JS:-missing}"
case $tool in npm) LOCK=package-lock.json;; pnpm) LOCK=pnpm-lock.yaml;; yarn1|berry) LOCK=yarn.lock;; esac
hapi() { # hapi <seed>
  [ -n "$hpid" ] && { kill $hpid; wait $hpid 2>/dev/null; }
  ( [ $tool = berry ] && export HAPI_BERRY=$BERRY_JS; HAPI_SEED=$1 exec python3 $S/hapi.py $PORT $w/hapi.log ms@2.1.3 ) > $w/hapi-$1.out 2>&1 & hpid=$!
  for i in $(seq 1 90); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done; }
trap '[ -n "$hpid" ] && kill $hpid 2>/dev/null' EXIT
mk() { cd $w/$1; printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}\n' > package.json
  printf 'node_modules\n.yarn\n' > .gitignore
  case $tool in
    npm)   npm install --no-audit --no-fund --silent > $w/mk-$1.log 2>&1;;
    pnpm)  pnpm install --silent > $w/mk-$1.log 2>&1;;
    yarn1) yarn install --silent > $w/mk-$1.log 2>&1;;
    berry) printf 'nodeLinker: node-modules\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; : > yarn.lock; $YB install > $w/mk-$1.log 2>&1;;
  esac; echo "  $1: first install: exit $?"; git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init; cp $LOCK $w/orig-$1.lock; }
inst() { # an empty node_modules, then the tool's frozen install
  rm -rf node_modules
  case $tool in
    npm)   c="npm ci --no-audit --no-fund";;
    pnpm)  c="pnpm install --frozen-lockfile";;
    yarn1) c="yarn install --frozen-lockfile";;
    berry) c="$YB install --immutable";;
  esac
  $c > $w/inst.log 2>&1; local rc=$?
  local f=node_modules/ms/index.js b="NOT INSTALLED"
  [ -f $f ] && { b=$(head -1 $f | grep -o 'socket-patched[ 0-9]*' || echo upstream); }
  printf '    %-44s exit %s  ms: %s %s\n' "$1" $rc "$b" "$([ $rc -ne 0 ] && grep -v '^$' $w/inst.log | grep -i -m3 'error\|YN00\|ERR_' | tr '\n' ' ' | cut -c1-260)"; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded'}), sorted({wv.get('code') for wv in e.get('warnings',[])}), e.get('error') or '')
"; }
undo() { case $mode in hosted) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;; vendored) $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;; esac; echo "  A: the undo: exit $?"; summ $w/undo.json
  cmp -s $LOCK $w/orig-A.lock && echo "    $LOCK: byte for byte" || echo "    $LOCK: DIFFERS from the original"; echo "    left: $(git status --porcelain | tr '\n' ';')"; }
blk() { echo "    A's lock entry: $(grep -n -A4 -m1 'ms@\|"node_modules/ms"\|/ms@\|ms@2' $LOCK | tr '\n' ' ' | cut -c1-420)"; }
echo "== $label: $tool $(case $tool in npm) npm --version;; pnpm) pnpm --version;; yarn1) yarn --version;; berry) $YB --version;; esac), $mode"
hapi 0
mk B; inst "B, before A is scanned"
mk A; inst "A, before the scan"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  A: scan --mode $mode: exit $?"; summ $w/scan.json; blk
[ -n "$COLD" ] && { rm -rf $w/cache; echo "  (the shared cache deleted)"; }
inst "A, after the scan"
cd $w/B; inst "B, after A installed the patch"
cmp -s $LOCK $w/orig-B.lock && echo "    B's $LOCK: byte for byte"
cd $w/A; inst "A again"
hapi 1
$SP scan --mode $mode --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  A: scan, a newer patch on offer: exit $?"; summ $w/scan2.json; blk
inst "A, after the newer patch"
cd $w/B; inst "B, after A installed the newer patch"
cd $w/A; undo
inst "A, after the undo"
cd $w/B; inst "B, after A's undo"
cmp -s $LOCK $w/orig-B.lock && echo "    B's $LOCK: byte for byte"
echo "    the cache: $(ls $w/cache 2>/dev/null | tr '\n' ' ')"
