#!/bin/bash
# rows.sh <binary> <port> <project-dir of catmk_rc.sh> <hosted|vendored>: one berry catalog project
# through the scan, then in fresh copies of the committable files: an immutable install, a plain
# install (which copy each member gets, what the install does to the lock), vex after it, the undo,
# and an immutable install of what the undo left. Needs ../hapi.py on <port> serving left-pad@1.3.0
# with HAPI_BERRY set, and Yarn at $ROWS_HOME/yb (npm i --prefix $ROWS_HOME/yb @yarnpkg/cli-dist@<v>).
S=${ROWS_HOME:?a work directory}; SP=$1; PORT=$2; d=$3; MODE=$4; label=$(basename $d)
YB="node $S/yb/node_modules/@yarnpkg/cli-dist/bin/yarn.js"
w=$(mktemp -d -p $d run-$MODE.XXXX); mkdir -p $w/proj; (cd $d/orig && tar cf - .) | (cd $w/proj && tar xf -); cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json:', open('$1').read()[:300].replace(chr(10),' | ')); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings', sorted({w_.get('code') for w_ in e.get('warnings',[])}))
for ev in e.get('events',[]):
    if ev.get('action') in ('failed','skipped'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:300])
"; }
copy() { mkdir -p $w/$1; tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz . | (cd $w/$1 && tar xf -); }
members() { for m in a b; do f=$(find packages/$m/node_modules/left-pad/ node_modules/left-pad/ -maxdepth 1 -name index.js 2>/dev/null | head -1); [ -n "$f" ] && echo "    packages/$m: $(grep -q 'socket-patched' $(readlink -f $f) && echo PATCHED || echo upstream)"; done; }
immutable() { copy $1; (cd $w/$1 && env -u CI YARN_GLOBAL_FOLDER=$w/$1-global YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable > $w/$1.log 2>&1; echo "  yarn install --immutable [$1]: exit $?  $(grep -m3 'YN0028\|YN0018' $w/$1.log | sed 's/.*YN00/YN00/' | cut -c1-90 | tr '\n' ' ')"; members); }
echo "== $label $MODE: rc lines: $(grep -c . .yarnrc.yml), keys repeated: $(grep -o '^[A-Za-z]*:' .yarnrc.yml | sort | uniq -d | tr '\n' ' ')"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan: exit $?"; summ $w/s1.json
echo "    resolutions written: $(python3 -c "import json; print(sorted((json.load(open('package.json')).get('resolutions') or {}).keys()))")"
immutable f1
copy p1; cd $w/p1
env -u CI YARN_GLOBAL_FOLDER=$w/p1-global YARN_ENABLE_GLOBAL_CACHE=false $YB install > $w/p1.log 2>&1; echo "  yarn install [p1]: exit $?"; members
echo "    the install changed: $(for f in package.json yarn.lock; do cmp -s $f $w/proj/$f || echo -n "$f "; done)"; grep -n '^"left-pad@' yarn.lock | cut -c1-110 | sed 's/^/      /'
$SP vex $API > $w/vex.json 2> $w/vex.err; echo " vex after the install: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no document')") $(grep -v -i 'api-token\|Continuing anyway' $w/vex.err | head -3 | cut -c1-200 | tr '\n' ' ')"
if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/c.json 2>&1; echo " vendor --check: exit $?"; summ $w/c.json; fi
$SP scan --mode $MODE --yes --json $API > $w/s2.json 2>$w/s2.err; echo " rescan: exit $?"; summ $w/s2.json
echo "    resolutions after the rescan: $(python3 -c "import json; print(sorted((json.load(open('package.json')).get('resolutions') or {}).keys()))")"
cd $w/proj
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $w/u.json 2>$w/u.err; else $SP rollback --yes --json $API > $w/u.json 2>$w/u.err; fi; echo " undo (of the scan's own files): exit $?"; summ $w/u.json
echo "    against the files Yarn locked: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | wc -l) files"
immutable f2
