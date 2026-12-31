#!/bin/bash
# usage: vendored.sh <socket-patch binary> <work dir> <vlt.js>    env: PORT (18931), TOOLS
# The scalar-registry project of row.sh in vendored mode: the scan with --vex, a fresh clone under `vlt ci`,
# `vendor --check`, `vex` with nothing installed and after the install, `vendor --revert` against the pre-scan lock.
BIN=$1; W=$2; VLT="node $3"; PORT=${PORT:-18931}; HERE=$(cd "$(dirname "$0")" && pwd); TOOLS=${TOOLS:-$HERE/..}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc XDG_DATA_HOME=$W/xdgd XDG_STATE_HOME=$W/xdgs
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
env_() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}))" $1; }
stmts() { python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d.get('statements',[])),'statement(s)')" $1 2>/dev/null || echo "no document"; }
rm -rf $W/proj $W/clone $W/lockonly; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "is-odd": "3.0.1"\n  }\n}\n' > package.json
echo '{"config":{"registry":"https://registry.npmjs.org/"}}' > vlt.json
echo "== vendored, vlt $($VLT --version), vlt.json: $(cat vlt.json)"; $VLT install > $W/i0.log 2>&1; echo " vlt install: exit $?"
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
python3 $TOOLS/hapi.py $PORT $W/hapi.log is-odd@3.0.1 > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && break; sleep 0.5; done; sleep 1
$BIN scan --mode vendored --yes --json --vex $W/scan-vex.json $API > $W/s1.json 2> $W/s1.err; echo " scan --mode vendored --vex: exit $? $(env_ $W/s1.json); document: $(stmts $W/scan-vex.json)"
$G add -A; $G commit -qm vendored
git clone -q $W/proj $W/lockonly; (cd $W/lockonly; $BIN vex $API --output vex.json > $W/vex-lockonly.out 2>&1; echo " a fresh clone, nothing installed, vex: exit $?; $(stmts vex.json)"
  $BIN vendor --check --json $API > $W/check.json 2>/dev/null; echo "    vendor --check: exit $? $(env_ $W/check.json)")
git clone -q $W/proj $W/clone; (cd $W/clone; $VLT ci > $W/ci.log 2>&1; echo " a fresh clone, vlt ci: exit $?; line 1: $(head -1 node_modules/is-odd/index.js | cut -c1-30); git status: [$(git status --short | tr '\n' ' ')]"
  $BIN vex $API --output vex.json > $W/vex-installed.out 2>&1; echo "    vex after the install: exit $?; $(stmts vex.json)")
$BIN vendor --revert --yes --json $API > $W/rv.json 2> $W/rv.err; echo " vendor --revert: exit $? $(env_ $W/rv.json)"
for f in package.json vlt-lock.json; do git diff --quiet HEAD~1 -- $f && echo "    $f: as before the scan" || echo "    $f: differs from before the scan"; done
kill $HPID 2>/dev/null; wait $HPID 2>/dev/null; exit 0
