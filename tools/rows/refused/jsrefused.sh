#!/bin/bash
# jsrefused.sh <cli> <work> <api-url> npm|yarn|pnpm offline|online: #3103's
# row for the npm-family tools. A project locked and installed by the real
# tool (ms 2.1.3), a hosted pin, the patched build installed, the undo.
# offline: the refused undo and its printed remedy verbatim, then the
# tool's install. Needs ../hapi.py <port> <log> ms@2.1.3 on <api-url>.
set -u
BIN=$1; W=$2; API=$3; TOOL=$4; ROW=$5
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost npm_config_update_notifier=false CI=1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=$API SOCKET_PROXY_URL=$API SOCKET_PATCH_SERVER_URL=$API SOCKET_API_TOKEN=sktsec_SECRETAPITOKEN SOCKET_ORG_SLUG=o "$BIN" "$@" 2>&1 | grep -v 'does not look like a Socket API token\|Got: '; }
state() { echo "   node_modules/ms/index.js: $(grep -c 'socket-patched' node_modules/ms/index.js 2>/dev/null) patched line(s)"; }
case $TOOL in
  npm)  INSTALL="npm install --no-audit --no-fund"; FROZEN="npm ci --no-audit --no-fund" ;;
  yarn) INSTALL="yarn install --non-interactive"; FROZEN="yarn install --frozen-lockfile --non-interactive" ;;
  pnpm) INSTALL="pnpm install --no-frozen-lockfile --store-dir $W/pnpm-store-$ROW"; FROZEN="pnpm install --frozen-lockfile --store-dir $W/pnpm-store-$ROW" ;;
esac
P=$W/$TOOL-$ROW; rm -rf "$P"; mkdir -p "$P"; cd "$P"; git init -q .
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "ms": "2.1.3"\n  }\n}\n' > package.json
printf 'node_modules\n' > .gitignore
$INSTALL 2>&1 | grep -v '^$' | tail -1 | cut -c1-120; state
git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
echo '$ socket-patch scan --mode hosted --yes'; sp scan --mode hosted --yes | grep -E 'Switched|^  [12]\.|rror|arning' | cut -c1-260; echo "   git status: $(git status --short | tr '\n' ';')"
echo "\$ $INSTALL"; $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state
case "$ROW" in
offline)
  echo '$ socket-patch rollback --offline --yes'; OUT=$(sp rollback --offline --yes); echo "$OUT" | cut -c1-700
  FILES=$(echo "$OUT" | sed -n 's/.*`git checkout -- \([^`]*\)`.*/\1/p' | head -1)   # the printed remedy, verbatim
  if [ -n "$FILES" ]; then
    echo "\$ git checkout -- $FILES && $INSTALL"; git checkout -- $FILES && $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state; echo "   git status: $(git status --short | tr '\n' ';')"
    echo "\$ $FROZEN"; $FROZEN 2>&1 | grep -v '^$' | tail -1 | cut -c1-200; state
  else
    echo "   (the undo restored the files offline)"; $INSTALL 2>&1 | grep -v '^$' | tail -1 | cut -c1-200; state
  fi
  echo '$ socket-patch list'; sp list | head -2 ;;
online)
  echo '$ socket-patch rollback --yes'; sp rollback --yes | cut -c1-1200; echo "   git status: $(git status --short | tr '\n' ';')"; state
  echo "\$ $INSTALL"; $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state ;;
esac
