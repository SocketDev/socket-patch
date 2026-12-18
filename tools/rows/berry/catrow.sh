#!/bin/bash
# usage: catrow.sh <label> <port> <where: parent|own|home> [<catalog name>]
#   env: ROWS_HOME (holds sp-main), YBJS (yarn.js of `npm i @yarnpkg/cli-dist@<v>`, 4.10 or later)
# One Yarn berry project whose root declares `ms: "catalog:"` (or `catalog:<name>`), with the catalog in
# the project's own .yarnrc.yml, in one a directory above it, or in the home folder's. Against ../hapi.py:
# the hosted scan, the resolutions it wrote, `vex`, an immutable install of the pinned state, a plain
# install (what it leaves in the lock and in node_modules), `vex` again, a second scan, the rollback.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); YBJS=${YBJS:?yarn.js}; YB="node $YBJS"
label=$1; PORT=$2; WHERE=$3; NAMED=$4
d=$R/proj/$label; rm -rf $d; mkdir -p $d/top/proj $d/home; cd $d/top/proj
RC='nodeLinker: node-modules
enableGlobalCache: false
enableTelemetry: false
unsafeHttpWhitelist: ["127.0.0.1"]
'
if [ -n "$NAMED" ]; then CAT="catalogs:
  $NAMED:
    ms: ^2.1.3
"; else CAT='catalog:
  ms: ^2.1.3
'; fi
printf '{"name":"catproj","version":"1.0.0","private":true,"dependencies":{"ms":"catalog:%s","has-flag":"4.0.0"}}\n' "$NAMED" > package.json
printf '%s' "$RC" > .yarnrc.yml; : > yarn.lock
case $WHERE in
  own) printf '%s' "$CAT" >> .yarnrc.yml ;;
  parent) printf '%s' "$CAT" > $d/top/.yarnrc.yml ;;
  home) printf '%s' "$CAT" > $d/home/.yarnrc.yml ;;
esac
export HOME=$d/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1; unset CI
SP=${SP:-$R/sp-main}; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
echo "== $label: the catalog in the $WHERE rc file${NAMED:+ (named $NAMED)}, yarn $($YB --version)"
$YB install > $d/mk.log 2>&1; echo " yarn install (unpatched): exit $?"; grep -n '^"ms@' yarn.lock | sed 's/^/   lock /'
rm -rf node_modules; cp yarn.lock $d/lock.orig; cp package.json $d/package.json.orig
HOME=/root HAPI_BERRY=$YBJS python3 $HERE/../hapi.py $PORT $d/hapi.log ms@2.1.3 > $d/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $d/hapi.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
e=json.load(open('$1'))
print('   status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [w.get('code') for w in e.get('warnings') or []])"; }
vexsum() { $SP vex -O $d/$1.vex.json --json $API > $d/$1.vexenv.json 2>$d/$1.vex.err; echo " vex [$1]: exit $?, $(python3 -c "
import json
try: v=json.load(open('$d/$1.vex.json'))
except Exception as x: v={}
print('statements', [(s.get('status'), [p.get('@id') for p in s.get('products',[])][:1]) for s in v.get('statements') or []])
e=json.load(open('$d/$1.vexenv.json')); print('  ', [(x.get('purl'), x.get('errorCode')) for x in e.get('events') or [] if x.get('errorCode')], [w.get('code') for w in e.get('warnings') or []])
" | tr '\n' ' ' | cut -c1-420)"; }
$SP scan --mode hosted --yes --json $API > $d/s1.json 2>$d/s1.err; echo " scan --mode hosted: exit $?"; summ $d/s1.json
echo "   resolutions: $(python3 -c "import json;print(sorted(json.load(open('package.json')).get('resolutions',{})))")"
grep -n '^"ms@' yarn.lock | cut -c1-70 | sed 's/^/   lock /'; cp yarn.lock $d/lock.pinned
vexsum pinned
$YB install --immutable > $d/imm.log 2>&1; echo " yarn install --immutable (pinned): exit $?"; grep -m3 'YN0028' $d/imm.log | cut -c1-110 | sed 's/^/   /'
$YB install > $d/plain.log 2>&1; echo " yarn install (pinned): exit $?"
echo "   lock: $(cmp -s yarn.lock $d/lock.pinned && echo 'still pinned' || { cmp -s yarn.lock $d/lock.orig && echo 'equals the pre-scan lock' || echo 'something else'; })"
echo "   node_modules/ms/index.js line 1: $(head -1 node_modules/ms/index.js 2>&1 | cut -c1-40)"
echo "   package.json resolutions left: $(python3 -c "import json;print(len(json.load(open('package.json')).get('resolutions',{})))")"
vexsum installed
$SP scan --mode hosted --yes --json $API > $d/s2.json 2>$d/s2.err; echo " scan --mode hosted, again: exit $?"; summ $d/s2.json
echo "   lock: $(cmp -s yarn.lock $d/lock.pinned && echo 'equals the first pinned lock' || echo 'differs from the first pinned lock')"
$SP rollback --yes --json $API > $d/rb.json 2>$d/rb.err; echo " rollback: exit $?"; summ $d/rb.json
echo "   lock: $(cmp -s yarn.lock $d/lock.orig && echo 'equals the pre-scan lock' || echo DIFFERS); package.json: $(cmp -s package.json $d/package.json.orig && echo 'equals' || echo DIFFERS)"
kill $HPID 2>/dev/null
