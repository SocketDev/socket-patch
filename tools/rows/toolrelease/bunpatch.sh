#!/bin/bash
# row.sh <bun-version> <mode>: an override and a `bun patch` in one project
S=$1; v=$2; MODE=$3; SP=$S/work/sp-main; PORT=8472
export PATH=$S/tools/bun-$v/bin:$PATH SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
w=$S/work/bp/run-$v-$MODE; rm -rf $w; mkdir -p $w/proj; (cd $S/work/bp/p-$v && tar cf - --exclude=node_modules --exclude='*.log' .) | (cd $w/proj && tar xf -); cp -a $w/proj $w/orig; cd $w/proj
(BUN_INSTALL_CACHE_DIR=$w/c0 bun install --frozen-lockfile > $w/i0.log 2>&1; echo " install: exit $?")
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json:', open('$1').read()[:300].replace(chr(10),' | ')); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings', sorted({w_.get('code') for w_ in e.get('warnings',[])}))
for ev in e.get('events',[]):
    print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:200].replace('$S','<S>'))
"; }
fresh() { f=$w/$1; mkdir -p $f; tar cf - --exclude=node_modules . | (cd $f && tar xf -); (cd $f && BUN_INSTALL_CACHE_DIR=$w/$1-cache bun install --frozen-lockfile > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $? $(grep -m2 -i 'error' $w/$1.log | cut -c1-160)"; for p in has-flag ms left-pad; do echo "    $p: $(grep -q 'socket-patched' node_modules/$p/index.js && echo PATCHED || echo unpatched) $(grep -q 'local edit' node_modules/$p/index.js && echo '+local edit')"; done); }
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan: exit $?"; summ $w/s1.json
fresh f1
$SP vex $API > $w/vex.json 2>$w/vex.err; echo " vex: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no document')")"
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $w/u.json 2>$w/u.err; else $SP rollback --yes --json $API > $w/u.json 2>$w/u.err; fi; echo " undo: exit $?"; summ $w/u.json
echo "  vs the tool's files: $(for f in package.json bun.lock patches/ms@2.1.2.patch; do cmp -s $w/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | wc -l) files"
fresh f2
