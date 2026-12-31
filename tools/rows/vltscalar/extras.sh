#!/bin/bash
# usage: extras.sh <socket-patch binary> <work dir> <vlt.js>     env: PORT (18911), TOOLS
# The scalar-registry project of row.sh on a plain hosted scan (no --vex, human output), then the one edit that
# clears the warning: `registries.npm` beside `registry` in vlt.json, a reinstall, and the scan with --vex again.
BIN=$1; W=$2; VLT="node $3"; PORT=${PORT:-18911}; HERE=$(cd "$(dirname "$0")" && pwd); TOOLS=${TOOLS:-$HERE/..}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc XDG_DATA_HOME=$W/xdgd XDG_STATE_HOME=$W/xdgs
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
stmts() { python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d.get('statements',[])),'statement(s)')" $1 2>/dev/null || echo "no document"; }
rm -rf $W/proj; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "is-odd": "3.0.1"\n  }\n}\n' > package.json
echo '{"config":{"registry":"https://registry.npmjs.org/"}}' > vlt.json
echo "== vlt $($VLT --version), vlt.json: $(cat vlt.json)"; $VLT install > $W/i0.log 2>&1; echo " vlt install: exit $?"
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
python3 $TOOLS/hapi.py $PORT $W/hapi.log is-odd@3.0.1 > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && break; sleep 0.5; done; sleep 1
echo " \$ socket-patch scan --mode hosted --yes        (no --vex, human output)"
$BIN scan --mode hosted --yes $API > $W/plain.out 2> $W/plain.err; echo "   exit $?"; grep -v 'api-token\|Got: tok' $W/plain.out $W/plain.err | sed 's/^[^:]*plain\.\(out\|err\):/   \1| /' | cut -c1-330
$G add -A; $G commit -qm hosted
echo " \$ socket-patch scan --mode hosted --yes --vex vex.json      (a second run on the pinned lock, human output)"
$BIN scan --mode hosted --yes --vex $W/v2.json $API > $W/second.out 2> $W/second.err; echo "   exit $?; document: $(stmts $W/v2.json)"; grep -v 'api-token\|Got: tok' $W/second.out $W/second.err | sed 's/^[^:]*second\.\(out\|err\):/   \1| /' | cut -c1-330
echo " then: \"registries\": {\"npm\": ...} added beside \"registry\" in vlt.json, vlt install"
echo '{"config":{"registry":"https://registry.npmjs.org/","registries":{"npm":"https://registry.npmjs.org/"}}}' > vlt.json
$VLT install > $W/i1.log 2>&1; echo "   vlt install: exit $?; lock options: $(python3 -c "import json;l=json.load(open('vlt-lock.json'));print(json.dumps(l.get('options')), [ (k,v[3:]) for k,v in l['nodes'].items() if 'is-odd' in k])"); git status: [$(git status --short | tr '\n' ' ')]; line 1: $(head -1 node_modules/is-odd/index.js | cut -c1-30)"
$BIN scan --mode hosted --yes --json --vex $W/v3.json $API > $W/third.json 2> $W/third.err; echo "   scan --mode hosted --vex: exit $?; $(python3 -c "import json;e=json.load(open('$W/third.json'));print(e['status'], e['summary']['applied'], sorted(w['code'] for w in e.get('warnings',[])))"); document: $(stmts $W/v3.json)"
kill $HPID 2>/dev/null; wait $HPID 2>/dev/null; exit 0
