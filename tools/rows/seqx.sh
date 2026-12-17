#!/bin/bash
# usage: seqx.sh <label> <port> <pkg>...   env: MODE=vendored|hosted (vendored), PKGS2 (limits the newer patch), TAG, FRESH1
# One npm-family project (npm*, yarn1*, berry*, bun* by its label) against hapi.py: the scan, a newer patch of the
# same releases, a frozen install in a fresh copy, vex, the undo compared byte for byte, then rollback and remove
# from the newer state. ROWS_HOME holds sp-main (the binary) and proj/<label>/{proj,orig}: the project as its tool
# locked it, and a copy of its files. A berry project needs YARN_BERRY (yarn.js of `npm i @yarnpkg/cli-dist@<v>`)
# and `unsafeHttpWhitelist: ["127.0.0.1"]` in .yarnrc.yml for hosted rows.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); YBJS=${YARN_BERRY:-$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js}
label=$1; PORT=$2; shift 2; PKGS="$@"; MODE=${MODE:-vendored}
d=$R/proj/$label; w=$d/seq-$PORT${TAG}; rm -rf $w; mkdir -p $w/proj; (cd $d/proj && tar cf - --exclude=node_modules --exclude=.yarn .) | (cd $w/proj && tar xf -); cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP=${SP:-$R/sp-main}; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="node $YBJS"
serve() { [[ $label == berry* ]] && export HAPI_BERRY=$YBJS; [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; local pk="$PKGS"; [ "$1" = 1 ] && [ -n "$PKGS2" ] && pk="$PKGS2"; HAPI_SEED=$1 python3 $HERE/hapi.py $PORT $w/hapi.log $pk > $w/hapi$1.out 2>&1 & HPID=$!; for i in $(seq 240); do [ "$(wc -l < $w/hapi$1.out)" -ge $(echo $pk | wc -w) ] && break; sleep 0.5; done; sleep 1; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:330])
"; }
frozen() { case $label in
  npm*) npm ci --no-audit --no-fund --cache $1-cache ;;
  yarn1*) yarn install --frozen-lockfile --cache-folder $1-cache ;;
  berry*) YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable ;;
  bun*) BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  esac; }
fresh() { local f=$w/$1; rm -rf $f $w/$1-cache; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz .) | (cd $f && tar xf -)
  (cd $f && frozen $w/$1 > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?"; grep -m3 -i 'error\|YN0028\|YN0018\|lockfile' $w/$1.log | cut -c1-240
   for f2 in $(find node_modules -path "*node_modules/*/index.js" 2>/dev/null | xargs grep -l 'socket-patched' 2>/dev/null | head -8); do echo "    $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done) }
left() { echo "  files: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | tr '\n' ' ')"; }
undo() { if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API; else $SP rollback --yes --json $API; fi; }
serve 0
echo "== $label $MODE ($PKGS)"; $SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
[ -n "$FRESH1" ] && fresh f1
cp -r $w/proj $w/proj-at-first
serve 1
$SP scan --mode $MODE --yes --json $API > $w/s2.json 2>$w/s2.err; echo " newer patch scan exit $?"; summ $w/s2.json
echo " old uuid refs: $(grep -c 'a00000' package.json package-lock.json yarn.lock bun.lock .yarnrc.yml .npmrc 2>/dev/null | tr '\n' ' ')"
fresh f2
cp -r $w/proj $w/proj-at-newer
if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/c2.json 2>&1; echo " vendor --check exit $?"; summ $w/c2.json; fi
$SP vex $API > $w/vex2.json 2> $w/vex2.err; echo " vex exit $?: $(python3 -c "
import json
try:
    v=json.load(open('$w/vex2.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no doc')") $(grep -v 'api-token\|Got: tok' $w/vex2.err | head -2 | cut -c1-200)"
undo > $w/u1.json 2>$w/u1.err; echo " undo exit $?"; summ $w/u1.json; left
if [ -d .socket ]; then
  undo > $w/u2.json 2>$w/u2.err; echo " undo again exit $?"; summ $w/u2.json; left
fi
for alt in rollback remove; do [ $MODE = hosted ] && [ $alt = rollback ] && continue; rm -rf $w/alt; cp -r $w/proj-at-newer $w/alt; (cd $w/alt; if [ $alt = remove ]; then $SP remove pkg:npm/has-flag@4.0.0 --yes --json $API > $w/$alt.json 2>&1; else $SP rollback --yes --json $API > $w/$alt.json 2>&1; fi; echo " [$alt from the newer state] exit $?"; summ $w/$alt.json; left
  if [ $alt = remove ]; then fresh_alt=$w/altf; rm -rf $fresh_alt $w/altf-cache; mkdir -p $fresh_alt; tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz . | (cd $fresh_alt && tar xf -); (cd $fresh_alt && frozen $w/altf > $w/altf.log 2>&1; echo "  frozen install after remove: exit $?"; for f2 in $(find node_modules -path "*node_modules/*/index.js" 2>/dev/null | xargs grep -l 'socket-patched' 2>/dev/null | head -8); do echo "    $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done)
    if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/c4.json 2>&1; echo "  vendor --check after remove exit $?"; summ $w/c4.json; fi; fi); done
kill $HPID 2>/dev/null
