#!/bin/bash
# flavor.sh <work-dir> <npm|pnpm|yarn1|bun> <npm|pnpm|pnpm-import|yarn1|bun>
# A project vendored (left-pad@1.3.0) under the first tool, then moved to the
# second (the first lock deleted, the second tool's lock written fresh or by
# `pnpm import`), then scanned again so the patch is wired into the new lock.
# Prints the ledger's flavor and wiring kinds after each scan, the undo, and a
# clean install by the second tool. UNDO picks the undo (default: rollback --yes);
# KEEP=1 leaves the first tool's lock beside the second's; AFTER="<args>" runs one
# more command between the failed undo and the second try (a remedy).
# env: BIN, PORT, ROW_HOME (see ../migrate/sp.sh); start `hapi.py $PORT <log> left-pad@1.3.0`.
set -u
W=$1; FIRST=$2; SECOND=$3; here=$(cd "$(dirname "$0")" && pwd); UNDO=${UNDO:-rollback --yes}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
d=$W/$FIRST-to-$SECOND${KEEP:+-keep}; rm -rf "$d" "$W/cold"; mkdir -p "$d" "$W/cold"; cd "$d"
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}}' > package.json
lockof() { case $1 in npm) echo package-lock.json;; pnpm|pnpm-import) echo pnpm-lock.yaml;; yarn1) echo yarn.lock;; bun) echo bun.lock;; esac; }
inst() { case $1 in npm) npm install --silent 2>&1 | tail -2;; pnpm) pnpm install --silent 2>&1 | tail -2;; pnpm-import) pnpm import 2>&1 | tail -1;;
         yarn1) yarn install --silent 2>&1 | grep -v '^warning' | tail -2;; bun) BUN_INSTALL_CACHE_DIR=$W/cold bun install 2>&1 | tail -2;; esac; }
sp() { "$here/../migrate/sp.sh" "$d" "$@"; }
names() { for f in package-lock.json pnpm-lock.yaml yarn.lock bun.lock package.json pnpm-workspace.yaml; do [ -f $f ] && echo "    $f: $(grep -c '\.socket/vendor/npm' $f) line(s) name the patch"; done
          echo "    artifact: $(ls .socket/vendor/npm/*/*.tgz >/dev/null 2>&1 && echo kept || echo none); ledger: $(grep -o '"flavor": "[a-z-]*"' .socket/vendor/state.json 2>/dev/null) $(grep -o '"kind": "[a-z_]*"' .socket/vendor/state.json 2>/dev/null | sed 's/"kind": //' | tr '\n' ' ')"; }
inst $FIRST
echo "== $FIRST, vendored scan"; sp scan --mode vendored --yes | grep -v '^$\|Saved about\|Next steps\|Commit .socket\|to update the installed' | cut -c1-300 | head -8; names
echo "== the move to $SECOND"; rm -rf node_modules
[ $SECOND = pnpm-import ] && inst $SECOND
[ -z "${KEEP:-}" ] && [ "$(lockof $FIRST)" != "$(lockof $SECOND)" ] && rm -f "$(lockof $FIRST)"
[ $SECOND != pnpm-import ] && inst $SECOND
names
echo "== scan again"; sp scan --mode vendored --yes | grep -v '^$\|Saved about\|Next steps\|Commit .socket\|to update the installed' | cut -c1-300 | head -8; names
echo "-- vendor --check"; sp vendor --check | cut -c1-300 | head -4
echo "-- $UNDO"; sp $UNDO | cut -c1-420 | head -8; names
[ -n "${AFTER:-}" ] && { echo "-- $AFTER"; sp $AFTER | grep -v '^$' | cut -c1-300 | head -8; names; }
echo "-- $UNDO, again"; sp $UNDO | cut -c1-200 | head -4; names
echo "-- a clean install by $SECOND"; rm -rf node_modules "$W/cold"; mkdir -p "$W/cold"
case $SECOND in
  bun) BUN_INSTALL_CACHE_DIR=$W/cold bun install --frozen-lockfile 2>&1 | tail -2;;
  npm) npm ci --cache "$W/cold" 2>&1 | grep -i 'err\|added' | head -3;;
  pnpm|pnpm-import) pnpm install --frozen-lockfile 2>&1 | tail -2;;
  yarn1) yarn install --frozen-lockfile --silent 2>&1 | grep -v '^warning' | tail -2;;
esac
[ -f node_modules/left-pad/index.js ] && echo "    installed: $(head -c 22 node_modules/left-pad/index.js | head -1)"
