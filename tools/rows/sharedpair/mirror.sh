#!/bin/bash
# mirror.sh <work-dir> <cli> <port> <mode>: the mirror layout of jsrow.sh on npm. The pair lives in config/ and
# the root reaches it through links (package.json -> config/package.json, the same for the lock).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/mirror-$MODE; C=$W/cache-mirror-$MODE; rm -rf $P; mkdir -p $P/config; cd $P/config
printf '{"name":"mono","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n' > package.json
npm install --no-audit --no-fund --silent >/dev/null 2>&1; rm -rf node_modules; cd $P
printf 'node_modules\n' > .gitignore; ln -s config/package.json package.json; ln -s config/package-lock.json package-lock.json
ci() { (cd $1 && rm -rf $C node_modules; npm ci --no-audit --no-fund --cache $C > $W/ci.log 2>&1; echo "  npm ci in $1: exit $? [$(head -1 node_modules/has-flag/index.js 2>/dev/null | cut -c1-22)] $(grep -m1 -i 'npm error' $W/ci.log | cut -c1-160)"); }
ci .; ci config
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$\|Saved about\|Next steps\|^  [12]\.' | sed 's/^/  | /' | cut -c1-330; }
echo "== npm, the root links into config/, $MODE: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci config
echo "== rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out
echo "  git status: $(git status --short | tr '\n' ';')"
ci .; ci config
