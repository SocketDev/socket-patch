#!/bin/bash
# undo.sh <label> <where the registry line lives: var|home|both-differ> [bun binary]
# A Bun project locked through a mirror the user's npm config names, pinned by a hosted scan,
# then rolled back. Prints the lock's registry slot for is-number at each step and what
# `bun install --frozen-lockfile` does with the restored lock.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); label=$1; where=$2; BUN=${3:-bun}; CLI=${CLI:?the built socket-patch binary}
W=$(mktemp -d "$HERE/u.XXXXXX"); mkdir -p "$W/home" "$W/ci" "$W/proj"
M='registry=http://127.0.0.1:18811/\n'
UC=()
case $where in
  var)  printf "$M" > "$W/ci/.npmrc"; UC=(NPM_CONFIG_USERCONFIG="$W/ci/.npmrc");;
  home) printf "$M" > "$W/home/.npmrc";;
  both-differ) printf "$M" > "$W/home/.npmrc"; printf '; a CI userconfig with no registry line\n' > "$W/ci/.npmrc"; UC=(NPM_CONFIG_USERCONFIG="$W/ci/.npmrc");;
esac
printf '{"name":"app","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}\n' > "$W/proj/package.json"
E=(env -u BUN_INSTALL -u BUN_INSTALL_GLOBAL_DIR -u XDG_CACHE_HOME -u XDG_CONFIG_HOME -u NPM_CONFIG_REGISTRY -u npm_config_registry -u BUN_CONFIG_REGISTRY -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig
   NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost HOME="$W/home" BUN_INSTALL_CACHE_DIR="$W/cache" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "${UC[@]}")
API=(--api-url http://127.0.0.1:18821 --api-token tok --org o --patch-server-url http://127.0.0.1:18821)
slot() { python3 - "$1" <<'PY'
import re,sys
t=open(sys.argv[1]).read()
m=re.search(r'"is-number": \[("[^"]*"), ("[^"]*")', t)
print("spec=%s slot=%s" % (m.group(1), m.group(2)) if m else "no entry")
PY
}
cd "$W/proj"
echo "== $label  (bun $("$BUN" --version))"
"${E[@]}" "$BUN" install >"$W/install.out" 2>&1; echo "bun install                 rc=$?  $(slot bun.lock)"; cp bun.lock "$W/lock.orig"
"${E[@]}" "$CLI" scan --mode hosted --yes "${API[@]}" >"$W/scan.out" 2>&1; echo "scan --mode hosted --yes     rc=$?  $(slot bun.lock)"; cp bun.lock "$W/lock.hosted"
: > "$HERE/mirror.log"; : > "$HERE/pub.log"
"${E[@]}" ${RESTORE_ENV:-} "$CLI" rollback --yes "${API[@]}" >"$W/rollback.out" 2>&1; echo "rollback --yes              rc=$?  $(slot bun.lock)"
grep -iE 'warn|error|refus|could not|cannot' "$W/rollback.out" | head -4 | cut -c1-400
echo "   the restore asked: mirror: $(grep -c . "$HERE/mirror.log") request(s) $(awk '{print $1}' "$HERE/mirror.log" | sort -u | tr '\n' ' '); stand-in public registry: $(grep -c . "$HERE/pub.log") $(awk '{print $1}' "$HERE/pub.log" | sort -u | tr '\n' ' ')"
cmp -s bun.lock "$W/lock.orig" && echo "   restored lock: identical to the lock Bun wrote" || { echo "   restored lock: DIFFERS from the lock Bun wrote:"; diff "$W/lock.orig" bun.lock | cut -c1-230 | sed 's/^/     /'; }
rm -rf node_modules "$W/cache"; : > "$HERE/mirror.log"
"${E[@]}" "$BUN" install --frozen-lockfile >"$W/frozen.out" 2>&1; echo "bun install --frozen-lockfile rc=$?  $(tail -2 "$W/frozen.out" | tr '\n' ' ' | cut -c1-200)"
echo "   it fetched from the mirror: $(grep -c 'tgz' "$HERE/mirror.log") tarball(s)"
"${E[@]}" "$BUN" install >"$W/plain.out" 2>&1; echo "bun install (plain)           rc=$?  $(slot bun.lock)  $(cmp -s bun.lock "$W/lock.orig" && echo '(lock as Bun first wrote it)' || echo '(lock differs from the first)')"
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"
