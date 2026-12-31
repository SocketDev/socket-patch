#!/bin/bash
# usage: row.sh <socket-patch binary> <work dir> <vlt.js> <label> <vlt.json text|-> [vlt args]
#   env: PORT (18901), SPEC (is-odd@3.0.1), TOOLS (the directory that holds hapi.py; default: ..)
# A vlt project on one registry dependency whose registry is named a given way; a hosted scan with --vex; then what
# a fresh clone of the scan's commit installs under `vlt ci`, what `vex` attests before and after that install, and
# the undo: `rollback`, the lock against the pre-scan commit, `vlt ci` of the undone lock.
BIN=$1; W=$2; VLT="node $3"; LABEL=$4; VJ=$5; ARGS=$6; SPEC=${SPEC:-is-odd@3.0.1}; PORT=${PORT:-18901}
HERE=$(cd "$(dirname "$0")" && pwd); TOOLS=${TOOLS:-$HERE/..}; NAME=${SPEC%@*}; VER=${SPEC##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc XDG_DATA_HOME=$W/xdgd XDG_STATE_HOME=$W/xdgs
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
env_() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}), 'vex:', json.dumps(e.get('vex')) if 'vex' in e else '-')
PY
}
stmts() { python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d.get('statements',[])),'statement(s)',[s.get('status') for s in d.get('statements',[])])" $1 2>/dev/null || echo "no document"; }
line1() { head -1 node_modules/$NAME/index.js 2>/dev/null | cut -c1-40; }
rm -rf $W/proj $W/clone $W/lockonly; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "%s": "%s"\n  }\n}\n' $NAME $VER > package.json
[ "$VJ" != "-" ] && printf '%s\n' "$VJ" > vlt.json
echo "== $LABEL: vlt $($VLT --version); vlt.json: $VJ; args: ${ARGS:-none}"
$VLT install $ARGS > $W/i0.log 2>&1; echo " vlt install: exit $?; lock options: $(python3 -c "import json;print(json.dumps(json.load(open('vlt-lock.json')).get('options')))" 2>/dev/null)"
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
python3 $TOOLS/hapi.py $PORT $W/hapi.log $SPEC > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && break; sleep 0.5; done; sleep 1
$BIN scan --mode hosted --yes --json --vex $W/scan-vex.json $API > $W/s1.json 2> $W/s1.err; echo " scan --mode hosted --vex: exit $? $(env_ $W/s1.json); document: $(stmts $W/scan-vex.json)"
grep -o '"code": *"redirect_vlt_scalar_registry_ignored"[^}]*' $W/s1.json | head -1 | cut -c1-260
echo "    changed: [$(git status --short | tr '\n' ' ')]"; $G add -A; $G commit -qm hosted
git clone -q $W/proj $W/lockonly; (cd $W/lockonly; $BIN vex $API --output vex.json > $W/vex-lockonly.out 2>&1; echo " a fresh clone, nothing installed, vex: exit $?; $(stmts vex.json); $(grep -m1 -o 'may discard[^,]*\|no_applicable_patches' $W/vex-lockonly.out | head -1)")
git clone -q $W/proj $W/clone; (cd $W/clone; $VLT ci $ARGS > $W/ci.log 2>&1; echo " a fresh clone, vlt ci: exit $?; node_modules/$NAME/index.js line 1: $(line1); git status: [$(git status --short | tr '\n' ' ')]"
  $BIN vex $API --output vex.json > $W/vex-installed.out 2>&1; echo "    vex after the install: exit $?; $(stmts vex.json)")
cd $W/proj; $BIN rollback --yes --json $API > $W/rb.json 2> $W/rb.err; echo " rollback in the project: exit $? $(env_ $W/rb.json)"
git diff --quiet HEAD~1 -- vlt-lock.json && echo "    vlt-lock.json: as before the scan" || { echo "    vlt-lock.json: differs from before the scan"; git diff HEAD~1 -- vlt-lock.json | grep '^[-+] ' | cut -c1-230; }
rm -rf node_modules; $VLT ci $ARGS > $W/rbci.log 2>&1; echo "    vlt ci of the undone lock: exit $?; line 1: $(line1)"
kill $HPID 2>/dev/null; wait $HPID 2>/dev/null; exit 0
