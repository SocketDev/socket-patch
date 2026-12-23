#!/bin/bash
# pubrow.sh <binary> <port> <work-dir> <npm|pnpm|yarn1|bun|berry> [hosted|vendored]: what a scan leaves in
# the tarball a package publishes. A package that is not private (`@acme/lib`, files: [index.js]) with
# left-pad@1.3.0 locked by the real tool; the scan; then `npm pack` (and `yarn pack` for berry, `pnpm pack`
# for pnpm) and the packed package.json: does it hold the patch URL, and its access token?
# Needs hapi.py on <port> serving left-pad@1.3.0 (HAPI_BERRY set for berry). PNPM=<another pnpm>.
SP=$1; PORT=$2; W=$3/$4-${5:-hosted}; TOOL=$4; MODE=${5:-hosted}; PNPM=${PNPM:-pnpm}; TOKEN=22222222-2222-4222-8222-222222222222
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
rm -rf $W; mkdir -p $W/proj; cd $W/proj
echo '{"name":"@acme/lib","version":"1.0.0","main":"index.js","files":["index.js"],"dependencies":{"left-pad":"1.3.0"}}' > package.json
echo 'module.exports = require("left-pad")' > index.js
case $TOOL in
  npm) npm install --silent --cache $W/cache > $W/i.log 2>&1 ;;
  pnpm) CI=1 $PNPM install --store-dir $W/store > $W/i.log 2>&1 ;;
  yarn1) yarn install --cache-folder $W/cache > $W/i.log 2>&1 ;;
  bun) BUN_INSTALL_CACHE_DIR=$W/cache bun install > $W/i.log 2>&1 ;;
  berry) printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; : > yarn.lock
         env -u CI YARN_GLOBAL_FOLDER=$W/global node ${BERRY_JS:?yarn.js} install > $W/i.log 2>&1 ;;
esac || { echo "$TOOL: INSTALL FAILED"; tail -4 $W/i.log; exit 1; }
cp package.json $W/package.json.before
$SP scan --mode $MODE --yes --json $API > $W/s.json 2> $W/s.err; code=$?
sum=$(python3 -c "
import json; e=json.load(open('$W/s.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings', sorted({w.get('code') for w in e.get('warnings',[])}), 'events', sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')}))" 2>&1 | cut -c1-400)
echo "== $TOOL $($([ $TOOL = pnpm ] && echo $PNPM || echo true) --version 2>/dev/null) $MODE: scan exit $code  $sum"
echo "   files with the access token: $(grep -rl --exclude-dir=node_modules --exclude-dir=.yarn --exclude-dir=.git $TOKEN . 2>/dev/null | tr '\n' ' ')"
echo "   package.json: $(cmp -s package.json $W/package.json.before && echo unchanged || echo CHANGED)"
mkdir -p $W/out; npm pack --silent --pack-destination $W/out > /dev/null 2>$W/pack.err; t=$(ls $W/out/*.tgz 2>/dev/null | head -1)
echo "   npm pack: $(tar tzf $t | tr '\n' ' ')"
echo "   the packed package.json holds: the patch URL $(tar xzOf $t package/package.json | grep -c "/patch/npm/left-pad") time(s), the token $(tar xzOf $t package/package.json | grep -c $TOKEN) time(s), a .socket path $(tar xzOf $t package/package.json | grep -c '\.socket/') time(s)"
tar xzOf $t package/package.json | python3 -c "
import json,sys; d=json.load(sys.stdin)
for k in d:
    if k not in ('name','version','main','files'): print('     ', k, '=', json.dumps(d[k]).replace('$TOKEN','<the access token>')[:300])"
