#!/bin/bash
# jsrow.sh <work-dir> <cli> <port> <tool> <mode>: a JavaScript project whose package.json and lock a second
# directory reaches through links (services/api/package.json -> ../../package.json, the same for the lock),
# against hapi.py serving has-flag@4.0.0 on <port>. <tool> is npm, pnpm, yarn1 or bun; <mode> vendored or hosted.
# The twin of #3039 (vendored) and #3040 (hosted) outside Bundler. Prints the scan, a frozen install with a cold
# cache in each directory, vendor --check, vex, the undo, what it left and a frozen install again.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; TOOL=$4; MODE=$5
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
case $TOOL in npm) LOCK=package-lock.json;; pnpm) LOCK=pnpm-lock.yaml;; yarn1) LOCK=yarn.lock;; bun) LOCK=bun.lock;; esac
P=$W/$TOOL-$MODE; C=$W/cache-$TOOL-$MODE; rm -rf $P; mkdir -p $P/services/api; cd $P
printf '{"name":"mono","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n' > package.json
printf 'node_modules\n' > .gitignore
first() { case $TOOL in npm) npm install --no-audit --no-fund --silent;; pnpm) pnpm install --silent --store-dir $C/store;; yarn1) yarn install --silent --cache-folder $C;; bun) BUN_INSTALL_CACHE_DIR=$C bun install --silent;; esac; }
frozen() { case $TOOL in npm) npm ci --no-audit --no-fund --cache $C;; pnpm) pnpm install --frozen-lockfile --store-dir $C/store;; yarn1) yarn install --frozen-lockfile --cache-folder $C;; bun) BUN_INSTALL_CACHE_DIR=$C bun install --frozen-lockfile;; esac; }
first >/dev/null 2>&1
ln -s ../../package.json services/api/package.json
ln -s ../../$LOCK services/api/$LOCK
ci() { (cd $1 && rm -rf $C node_modules; frozen > $W/ci.log 2>&1; echo "  frozen install in $1: exit $? [$(head -1 node_modules/has-flag/index.js 2>/dev/null | cut -c1-22)] $(grep -m1 -i 'npm error\|ERR_PNPM\|^error\|ENOENT' $W/ci.log | cut -c1-220)"); }
ci .; ci services/api
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-330; }
echo "== $TOOL $MODE: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci services/api
[ "$MODE" = vendored ] && { $SP vendor --check $API > $W/check.out 2>&1; echo "  vendor --check: exit $?"; show $W/check.out | head -6; }
$SP vex $API > $W/vex.json 2> $W/vex.err; echo "  vex: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$W/vex.json')); print([s.get('status') for s in v.get('statements',[])])
except Exception as x: print('no doc')") $(grep -v 'api-token\|Got: tok' $W/vex.err | head -3 | cut -c1-240 | tr '\n' ' ')"
echo "== $TOOL $MODE: rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci services/api
