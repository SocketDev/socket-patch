#!/bin/bash
# scope.sh <label> <home|var> <registry port: 18831 (public stand-in answers 404) | 18832 (it holds a squat)> [bun]
# A Bun project with one dependency from a private scope registry that only the user's npm
# config names: in ~/.npmrc (home), or in the file NPM_CONFIG_USERCONFIG names (var), as
# actions/setup-node writes it. bun install, a hosted scan, a rollback, a cold frozen install.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); label=$1; where=$2; port=$3; BUN=${4:-bun}; CLI=${CLI:?the built socket-patch binary}
W=$(mktemp -d "$HERE/s.XXXXXX"); mkdir -p "$W/home" "$W/runner-temp" "$W/proj"
RC="@acme-rows:registry=http://127.0.0.1:$port/reg/\n//127.0.0.1:$port/reg/:_authToken=s3cret\n"
UC=()
case $where in
  home) printf "$RC" > "$W/home/.npmrc";;
  var)  printf "$RC" > "$W/runner-temp/.npmrc"; UC=(NPM_CONFIG_USERCONFIG="$W/runner-temp/.npmrc");;
esac
printf '{"name":"app","version":"1.0.0","dependencies":{"@acme-rows/pkg":"1.0.0"}}\n' > "$W/proj/package.json"
E=(env -u BUN_INSTALL -u BUN_INSTALL_GLOBAL_DIR -u XDG_CACHE_HOME -u XDG_CONFIG_HOME -u NPM_CONFIG_REGISTRY -u npm_config_registry -u BUN_CONFIG_REGISTRY -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig
   NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost HOME="$W/home" BUN_INSTALL_CACHE_DIR="$W/cache" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
   SOCKET_NPM_REGISTRY="http://127.0.0.1:$port/npmjs/" "${UC[@]}")
API=(--api-url http://127.0.0.1:18841 --api-token tok --org o --patch-server-url http://127.0.0.1:18841)
LOG=$HERE/$([ "$port" = 18831 ] && echo priv.log || echo squat.log)
entry() { grep -F '"@acme-rows/pkg": [' "$1" | sed -E 's/^ +//; s/sha512-(.{12})[^"]*/sha512-\1…/; s#127.0.0.1:[0-9]+/patch/npm/[^"]*#<the patch service>/…/pkg-1.0.0.tgz#' | cut -c1-200; }
asked() { sed -E 's#^(/[a-z]+/)@acme-rows/pkg#\1…#' "$LOG" | sort | uniq -c | awk '{printf "%s×[%s %s %s]  ", $1, $2, $3, $4}'; }
cd "$W/proj"
echo "== $label  (bun $("$BUN" --version))"
"${E[@]}" "$BUN" install >"$W/install.out" 2>&1; echo "bun install                    exit $?   $(entry bun.lock)"; cp bun.lock "$W/lock.orig"
"${E[@]}" "$CLI" scan --mode hosted --yes "${API[@]}" >"$W/scan.out" 2>&1; echo "scan --mode hosted --yes       exit $?   $(entry bun.lock)"
: > "$LOG"
"${E[@]}" "$CLI" rollback --yes ${RB_ARGS:-} "${API[@]}" >"$W/rollback.out" 2>&1; echo "rollback --yes ${RB_ARGS:-}                exit $?   $(entry bun.lock)"
grep -iE '^(error|warning)|cannot restore|could not' "$W/rollback.out" | grep -v "hoisted linker" | head -3 | cut -c1-330 | sed 's/^/     /'
echo "   the rollback asked: $(asked)"
cmp -s bun.lock "$W/lock.orig" && echo "   the lock: as Bun wrote it" || echo "   the lock: NOT as Bun wrote it"
rm -rf node_modules "$W/cache"; : > "$LOG"
"${E[@]}" "$BUN" install --frozen-lockfile >"$W/frozen.out" 2>&1; echo "bun install --frozen-lockfile  exit $?   $(grep -iE 'error|installed|Integrity' "$W/frozen.out" | head -2 | tr '\n' ' ' | cut -c1-160)"
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"
