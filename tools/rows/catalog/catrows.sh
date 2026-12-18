#!/bin/bash
# catrows.sh <binary> <port> <project-dir of catmk.sh> <hosted|vendored>: the scan, a frozen install in a
# fresh copy with an empty cache (does each member get the patched file?), the checks, the undo compared
# byte for byte with the files the tool locked, and a frozen install after it. Needs hapi.py on <port>
# serving left-pad@1.3.0 (HAPI_BERRY set for a berry project).
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
SP=$1; PORT=$2; d=$3; MODE=$4; label=$(basename $d); YB="node ${YARN_BERRY:-$S/yb/node_modules/@yarnpkg/cli-dist/bin/yarn.js}"
w=$d/run-$MODE-$(basename $SP); rm -rf $w; mkdir -p $w/proj; (cd $d/orig && tar cf - .) | (cd $w/proj && tar xf -); cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json:', open('$1').read()[:400].replace(chr(10),' | ')); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings', sorted({w_.get('code') for w_ in e.get('warnings',[])}))
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_check_ok') or ev.get('action') in ('failed','skipped'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:420])
"; }
frozen() { case $label in
  pnpm*) CI=1 pnpm install --frozen-lockfile --store-dir $1-store --config.virtualStoreType=project ;;
  bun*) BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  berry*) env -u CI YARN_GLOBAL_FOLDER=$1-global YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable ;;
  esac; }
fresh() { local f=$w/$1; mkdir -p $f; tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz . | (cd $f && tar xf -)
  (cd $f && frozen $w/$1 > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?  $(grep -m2 -i 'ERR_PNPM\|error:\|YN0028\|YN0018\|lockfile had changes' $w/$1.log | cut -c1-200 | tr '\n' ' ')"
   for m in a b; do f2=$(find packages/$m/node_modules/left-pad/ node_modules/left-pad/ -maxdepth 1 -name index.js 2>/dev/null | head -1); [ -n "$f2" ] && echo "    packages/$m sees $(dirname $f2): $(grep -q 'socket-patched' $(readlink -f $f2) && echo PATCHED || echo unpatched)"; done) }
left() { echo "  vs the tool's files: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done; for f in $(find . -type f -not -path './node_modules/*' -not -path './.yarn/*' -not -path './.socket/*' | sort); do [ -e $d/orig/$f ] || echo -n "$f ADDED; "; done) .socket: $(find .socket -type f 2>/dev/null | wc -l) files"; }
echo "== $label $MODE"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan: exit $?"; summ $w/s1.json
git diff --no-index --stat $d/orig . 2>/dev/null | grep -v node_modules | tail -1 | sed 's/^/   /'
fresh f1
if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/c.json 2>&1; echo " vendor --check: exit $?"; summ $w/c.json; fi
$SP vex $API > $w/vex.json 2> $w/vex.err; echo " vex: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no document')") $(grep -v 'api-token' $w/vex.err | head -2 | cut -c1-260 | tr '\n' ' ')"
$SP scan --mode $MODE --yes --json $API > $w/s2.json 2>$w/s2.err; echo " rescan: exit $?"; summ $w/s2.json
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $w/u.json 2>$w/u.err; else $SP rollback --yes --json $API > $w/u.json 2>$w/u.err; fi; echo " undo: exit $?"; summ $w/u.json; left
fresh f2
