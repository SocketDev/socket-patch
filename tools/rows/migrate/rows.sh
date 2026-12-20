#!/bin/bash
# rows.sh <work-dir> <npm|pnpm|yarn1> <bun|npm|pnpm-import> [vendored|hosted] [keep|drop]
# A project locked by the first tool, patched (left-pad@1.3.0), then given a second
# lock by the second tool: `bun install` (Bun migrates package-lock.json or
# pnpm-lock.yaml), `npm install` (npm seeds package-lock.json from yarn.lock) or
# `pnpm import`. `drop` deletes the first lock afterwards (the move is finished).
# Prints the check, vex, a dry scan, the undo, which locks still name the patch,
# whether the artifact is left, and a clean install by the second tool with a cold
# cache. env: BIN, PORT, ROW_HOME (see sp.sh); start `hapi.py $PORT <log> left-pad@1.3.0` first.
set -u
W=$1; FIRST=$2; SECOND=$3; MODE=${4:-vendored}; KEEP=${5:-keep}; here=$(cd "$(dirname "$0")" && pwd)
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
d=$W/$FIRST-$SECOND-$MODE-$KEEP; rm -rf "$d" "$W/cold"; mkdir -p "$d" "$W/cold"; cd "$d"
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}}' > package.json
case $FIRST in npm) npm install --silent; first=package-lock.json;; pnpm) pnpm install --silent; first=pnpm-lock.yaml;; yarn1) yarn install --silent; first=yarn.lock;; esac
sp() { "$here/sp.sh" "$d" "$@"; }
names() { for f in package-lock.json pnpm-lock.yaml yarn.lock bun.lock; do [ -f $f ] && echo "    $f: $(grep -c '\.socket/vendor/npm\|/patch/npm/' $f) line(s) name the patch"; done
          echo "    artifact: $(ls .socket/vendor/npm/*/*.tgz >/dev/null 2>&1 && echo kept || echo none)"; }
echo "== $FIRST, $MODE scan"; sp scan --mode $MODE --yes | sed -n 2,3p
rm -rf node_modules
case $SECOND in
  bun) BUN_INSTALL_CACHE_DIR=$W/cold bun install 2>&1 | tail -3; second=bun.lock;;
  npm) npm install 2>&1 | tail -1; second=package-lock.json;;
  pnpm-import) pnpm import 2>&1 | tail -1; second=pnpm-lock.yaml;;
esac
[ $KEEP = drop ] && rm -f $first
echo "== after the second tool ($KEEP)"; names
for c in "vendor --check" "vex -O /dev/null" "scan --mode $MODE --dry-run"; do echo "-- $c"; sp $c | cut -c1-300 | head -6; done
echo "-- rollback --yes"; sp rollback --yes | cut -c1-300 | head -6; names
echo "-- a clean install by the second tool, cold cache"; rm -rf node_modules "$W/cold"; mkdir -p "$W/cold"
case $SECOND in
  bun) BUN_INSTALL_CACHE_DIR=$W/cold bun install --frozen-lockfile 2>&1 | tail -2;;
  npm) npm ci --cache "$W/cold" 2>&1 | grep -i 'err\|added' | head -3;;
  pnpm-import) pnpm install --frozen-lockfile 2>&1 | tail -2;;
esac
[ -f node_modules/left-pad/index.js ] && echo "    installed: $(head -c 22 node_modules/left-pad/index.js | head -1)"
