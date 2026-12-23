#!/bin/bash
# berrybelow.sh <binary> <port> <work-dir> <hosted|vendored>: #3058's question on Yarn berry. A root berry
# project with a patch on offer (left-pad@1.3.0) and an independent berry project in tools/x (its own
# package.json and yarn.lock, ms@2.1.2, no patch). Berry merges every .yarnrc.yml above a project, so:
# does the scan create or change a root file that the project below reads? Needs hapi.py on <port> with
# HAPI_BERRY set, serving left-pad@1.3.0.
SP=$1; PORT=$2; W=$3; MODE=$4; YB="node ${BERRY_JS:?the yarn.js of npm i @yarnpkg/cli-dist}"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
yi() { env -u CI YARN_GLOBAL_FOLDER=$1 YARN_ENABLE_GLOBAL_CACHE=false $YB install "${@:2}"; }
rm -rf $W; mkdir -p $W/proj/tools/x; cd $W/proj
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}' > package.json
printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; : > yarn.lock
[ -n "$NORC" ] && rm .yarnrc.yml
echo '{"name":"x","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.2"}}' > tools/x/package.json; : > tools/x/yarn.lock
yi $W/global > $W/i-root.log 2>&1 || { echo "ROOT INSTALL FAILED"; tail -5 $W/i-root.log; exit 1; }
(cd tools/x && yi $W/global > $W/i-x.log 2>&1) || { echo "tools/x INSTALL FAILED"; tail -5 $W/i-x.log; exit 1; }
printf 'node_modules\n.yarn\n' > .gitignore; git init -q . && git add -A && git -c user.name=t -c user.email=t@t commit -qm base
below() { local f=$W/$1; rm -rf $f $f-global; mkdir -p $f; git ls-files -co --exclude-standard | tar cf - -T - | (cd $f && tar xf -)
  (cd $f/tools/x && yi $f-global --immutable > $f.log 2>&1; echo "  tools/x: yarn install --immutable [$1]: exit $?  $(grep -m2 'YN0028\|YN0018\|YN0001\|Usage Error' $f.log | cut -c1-200 | tr '\n' ' ') ms: $(ls node_modules/ms/index.js 2>/dev/null || echo MISSING)")
  (cd $f && yi $f-global --immutable > $f.root.log 2>&1; echo "  root:    yarn install --immutable [$1]: exit $?  $(grep -m2 'YN0028\|YN0018\|YN0001\|Usage Error' $f.root.log | cut -c1-200 | tr '\n' ' ') left-pad: $(grep -q socket-patched node_modules/left-pad/index.js 2>/dev/null && echo PATCHED || echo unpatched)"); }
echo "== berry $($YB --version) $MODE${NORC:+, no root rc}"; below before
$SP scan --mode $MODE --yes --json $API > $W/s1.json 2> $W/s1.err; echo " scan --mode $MODE: exit $?  $(python3 -c "
import json; e=json.load(open('$W/s1.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({w.get('code') for w in e.get('warnings',[])}))
for ev in e.get('events',[]):
    if ev.get('action') in ('failed','skipped'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:300])" 2>&1 | cut -c1-900)"
echo " what the scan changed: $(git status --porcelain | tr '\n' ';')"
below after
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $W/u.json 2> $W/u.err; else $SP rollback --yes --json $API > $W/u.json 2> $W/u.err; fi; echo " undo: exit $?; left: $(git status --porcelain | tr '\n' ';')"
