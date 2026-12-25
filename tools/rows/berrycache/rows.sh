#!/bin/bash
# usage: rows.sh <label> <hosted|vendored>
#   env: ROWS_HOME (holds sp-main and hapi.py), PORT (8481), BERRY_JS (the yarn.js of npm i @yarnpkg/cli-dist)
# A Yarn berry project on the node-modules linker that commits its cache (`enableGlobalCache: false`,
# `.yarn/cache` tracked), as a project whose CI runs `yarn install --immutable --immutable-cache` does.
# Every check is that CI install in a new clone of what is committed. LINKER=pnpm takes the pnpm linker;
# CHECK=1 adds --check-cache to the CI install.
S=${ROWS_HOME:?}; label=$1; mode=$2; PORT=${PORT:-8481}
w=$S/berrycache/$label-$mode; rm -rf $w; mkdir -p $w/A $w/home
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 HOME=$w/home NO_PROXY=127.0.0.1,localhost
unset CI
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="env YARN_ENABLE_TELEMETRY=0 node ${BERRY_JS:?}"
G="git -c user.email=a@b -c user.name=a"
( export HAPI_BERRY=$BERRY_JS; exec python3 $S/hapi.py $PORT $w/hapi.log ms@2.1.3 ) > $w/hapi.out 2>&1 & hpid=$!
trap 'kill $hpid 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done
n=0
ci() { # a new clone of the committed tree, then the CI install
  n=$((n+1)); local c=$w/ci-$n; git clone -q $w/A $c; cd $c
  $YB install --immutable --immutable-cache ${CHECK:+--check-cache} > $w/ci-$n.log 2>&1; local rc=$?
  local f=node_modules/ms/index.js b="NOT INSTALLED"
  [ -f $f ] && { b=$(head -1 $f | grep -o 'socket-patched[ 0-9]*' || echo upstream); }
  printf '    CI %-52s exit %s  ms: %s %s\n' "($1)" $rc "$b" "$([ $rc -ne 0 ] && grep -o 'YN00[0-9]*: .*' $w/ci-$n.log | grep -v 'YN0000: [└┌]' | head -3 | tr '\n' ' ' | cut -c1-300)"
  cd $w/A; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded'}), sorted({wv.get('code') for wv in e.get('warnings',[])}), e.get('error') or '')
for wv in e.get('warnings',[]): print('      warning', wv.get('code'), '|', (wv.get('detail') or wv.get('message') or '')[:600])
"; }
st() { echo "    git status: $(git status --porcelain | tr '\n' ';' | cut -c1-400)"; }
vexrow() { $SP vex --json $API --output $w/vex-$1.json > $w/vex-$1.out 2> $w/vex-$1.err; local rc=$?
  echo "  A: vex ($1): exit $rc $(python3 -c "
import json
try:
    d=json.load(open('$w/vex-$1.json')); print([ (s.get('status'), [p.get('@id','')[:40] for p in s.get('products',[])][:2]) for s in d.get('statements',[])])
except Exception as x: print('no document')
" 2>&1) $(grep -o '"code": *"[a-z_]*"' $w/vex-$1.out | sort -u | tr '\n' ' ')$(head -c 400 $w/vex-$1.err | tr '\n' ' ')"; rm -f $w/vex-$1.json; }

cd $w/A
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}\n' > package.json
printf 'nodeLinker: %s\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' "${LINKER:-node-modules}" > .yarnrc.yml
printf 'node_modules\n.yarn/install-state.gz\n' > .gitignore; : > yarn.lock
$YB install > $w/mk.log 2>&1; echo "== $label: Yarn $($YB --version), ${LINKER:-node-modules} linker, a committed cache, $mode; first install: exit $?"
git init -q . && git add -A && $G commit -qm init; cp yarn.lock $w/orig.lock
echo "    tracked cache: $(git ls-files .yarn/cache | tr '\n' ' ')"
ci "before the scan"
cp -r $w/A $w/A-human
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  A: scan --mode $mode: exit $?"; summ $w/scan.json; st
( cd $w/A-human; $SP scan --mode $mode --yes $API > $w/scan-human.out 2> $w/scan-human.err; echo "  (the human scan, on a copy: exit $?; in scan-human.out and .err)" )
git add -A; $G commit -qm 'what the scan wrote'
ci "what the scan wrote, committed"
vexrow before-install
$YB install > $w/inst1.log 2>&1; echo "  A: yarn install: exit $?  ms: $(head -1 node_modules/ms/index.js | grep -o 'socket-patched[ 0-9]*' || echo upstream)"; st
git add -A; $G commit -qm 'the cache after yarn install'
ci "after yarn install, the cache committed"
vexrow after-install
case $mode in hosted) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;; vendored) $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;; esac
echo "  A: the undo: exit $?"; summ $w/undo.json; cmp -s yarn.lock $w/orig.lock && echo "    yarn.lock: byte for byte" || echo "    yarn.lock: DIFFERS from the original"; st
( cd $w/A; git stash -q -u; git stash apply -q; ) 2>/dev/null
git add -A; $G commit -qm 'what the undo wrote'
ci "what the undo wrote, committed"
$YB install > $w/inst2.log 2>&1; echo "  A: yarn install: exit $?  ms: $(head -1 node_modules/ms/index.js | grep -o 'socket-patched[ 0-9]*' || echo upstream)"; st
git add -A; $G commit -qm 'the cache after the second yarn install'
ci "after yarn install, the cache committed"
echo "    tracked cache: $(git ls-files .yarn/cache | tr '\n' ' ')"
