#!/bin/bash
# usage: hosted.sh <socket-patch binary> <work dir> <vlt.js>
#   env: PORT (18801), SPEC (is-odd@3.0.1), DEPS ('{"ms":"2.1.3"}'), MARK (the line prepended to index.js; default
#        requires the first dependency DEPS adds), WATCH (ms), VLT_JSON
# The hosted twin of rows.sh: a vlt project on one direct registry dependency, a hosted pin of a patch that rewrites
# the package's own dependencies (../hapi.py with HAPI_DEPS and HAPI_MARKER). Then `vlt ci` and `vlt install` in fresh
# clones of the scan's commit, whether the package loads, `vex`, a second scan, `rollback` against the pre-scan files.
BIN=$1; W=$2; VLT="node $3"; SPEC=${SPEC:-is-odd@3.0.1}; DEPS=${DEPS:-'{"ms":"2.1.3"}'}; PORT=${PORT:-18801}; WATCH=${WATCH:-ms}
MARK=${MARK:-"/* socket-patched */ require('$WATCH');"}
HERE=$(cd "$(dirname "$0")" && pwd); NAME=${SPEC%@*}; VER=${SPEC##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
REG="--registry=https://registry.npmjs.org/"; G="git -c user.name=t -c user.email=t@example.invalid"
env_() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}))
PY
}
sp() { local out=$W/$1.json; shift; $BIN "$@" --json $API > $out 2> $out.err; echo "    socket-patch $*: exit $? $(env_ $out 2>/dev/null)"; }
has() { for d in node_modules/$WATCH node_modules/.vlt/*/node_modules/$WATCH; do [ -f $d/package.json ] && node -p "require('./$d/package.json').version"; done 2>/dev/null | sort -u | tr '\n' ' '; }
state() { echo "    $WATCH installed: [$(has)]; require('$NAME'): $(node -e "require('$NAME'); console.log('loads')" 2>&1 | grep -m1 -E 'loads|Cannot find module|Error' | cut -c1-70); line 1: $(head -1 node_modules/$NAME/index.js 2>/dev/null | cut -c1-50); declares: $(node -p "JSON.stringify(require('$NAME/package.json').dependencies||{})" 2>/dev/null)"; }
rm -rf $W/proj $W/clone*; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "%s": "%s"\n  }\n}\n' $NAME $VER > package.json
[ -n "$VLT_JSON" ] && printf '%s\n' "$VLT_JSON" > vlt.json
echo "== vlt $($VLT --version), hosted, $SPEC, the patch sets dependencies $DEPS"; $VLT install $REG > $W/i0.log 2>&1; echo " install: exit $?"; state
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
HAPI_DEPS=$DEPS HAPI_MARKER=$MARK python3 $HERE/../hapi.py $PORT $W/hapi.log $SPEC > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && break; sleep 0.5; done; sleep 1
echo " hosted scan:"; sp s1 scan --mode hosted --yes; echo "    changed: [$(git status --short | tr '\n' ' ')]"; $G add -A; $G commit -qm hosted
for how in ci install; do echo " a fresh clone of the scan's commit, vlt $how:"; rm -rf $W/clone-$how; git clone -q $W/proj $W/clone-$how
  (cd $W/clone-$how && $VLT $how $REG > $W/$how.log 2>&1; echo "    exit $? $(grep -m1 -i 'out of sync\|fetch failed\|error' $W/$how.log | cut -c1-110)"; echo "    git status: [$(git status --short | tr '\n' ' ')]"; state
   $BIN vex $API --output vex.json > $W/vex-$how.out 2>&1; echo "    vex: exit $? $(python3 -c "import json;print(len(json.load(open('vex.json')).get('statements',[])),'statements')" 2>/dev/null) $(grep -m1 -o 'dependency_not_installed\|omitting[^:]*' $W/vex-$how.out | head -1)"); done
echo " in the project:"; $VLT install $REG > $W/i1.log 2>&1; echo "    vlt install: exit $?"; state; echo "    git status: [$(git status --short | tr '\n' ' ')]"
sp s2 scan --mode hosted --yes; sp rb rollback --yes
for f in package.json vlt-lock.json vlt.json; do [ -e $f ] || continue; git diff --quiet HEAD~1 -- $f && echo "    $f: as before the scan" || echo "    $f: differs from before the scan"; done
rm -rf node_modules; $VLT ci $REG > $W/rbci.log 2>&1; echo "    vlt ci of the undone files: exit $?"; state
kill $HPID 2>/dev/null
