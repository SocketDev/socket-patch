#!/bin/bash
# jsrow.sh <work-dir> <cli> <port> <tool> <mode> [spec]: a library in the root (has-flag@4.0.0, patched by
# hapi.py on <port>) and examples/basic, a project with its own lock that takes the root by path
# ("mono": "<spec>", default file:../..). The JavaScript twin of #3059's cargo-fuzz layout. <tool> is npm,
# pnpm, yarn1 or bun; <mode> vendored or hosted. Prints the scan, a frozen install with a cold cache in each
# directory before and after it, what the example loads, the undo and the installs again.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; TOOL=$4; MODE=$5; SPEC=${6:-file:../..}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/$TOOL-$MODE; C=$W/cache-$TOOL-$MODE; rm -rf $P $C; mkdir -p $P/examples/basic; cd $P
printf '{"name":"mono","version":"1.0.0","main":"index.js","dependencies":{"has-flag":"4.0.0"}}\n' > package.json
printf 'module.exports = () => require("fs").readFileSync(require.resolve("has-flag"), "utf8").split("\\n")[0].slice(0, 22);\n' > index.js
printf '{"name":"basic","version":"1.0.0","private":true,"dependencies":{"mono":"%s"}}\n' "$SPEC" > examples/basic/package.json
printf 'console.log(require("mono")());\n' > examples/basic/run.js
printf 'node_modules\n' > .gitignore
first() { case $TOOL in npm) npm install --no-audit --no-fund --silent;; pnpm) pnpm install --silent --store-dir $C/store;; yarn1) yarn install --silent --cache-folder $C;; bun) BUN_INSTALL_CACHE_DIR=$C bun install --silent;; esac; }
frozen() { case $TOOL in npm) npm ci --no-audit --no-fund --cache $C;; pnpm) pnpm install --frozen-lockfile --store-dir $C/store;; yarn1) yarn install --frozen-lockfile --cache-folder $C;; bun) BUN_INSTALL_CACHE_DIR=$C bun install --frozen-lockfile;; esac; }
first >/dev/null 2>&1; (cd examples/basic && first > $W/first.log 2>&1 || { echo "  first install in examples/basic failed"; head -5 $W/first.log; })
ci() { (cd $1 && rm -rf $C node_modules; frozen > $W/ci.log 2>&1; echo "  frozen install in $1: exit $? $(grep -m1 -i 'npm error\|ERR_PNPM\|^error\|ENOENT' $W/ci.log | cut -c1-240)"); }
load() { (cd examples/basic && echo "  examples/basic loads: [$(node run.js 2>&1 | head -1 | cut -c1-80)]"); }
ci .; ci examples/basic; load
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-400; }
echo "== $TOOL $MODE: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci examples/basic; load
[ "$MODE" = vendored ] && { $SP vendor --check $API > $W/check.out 2>&1; echo "  vendor --check: exit $?"; show $W/check.out | head -6; }
echo "== $TOOL $MODE: rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci examples/basic; load
