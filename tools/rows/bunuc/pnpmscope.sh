#!/bin/bash
# pnpmscope.sh <label> <project|home|var> <registry port: 18831 | 18832 (squat)>
# The pnpm twin of scope.sh: one dependency from a private scope registry named in the project
# .npmrc, in ~/.npmrc, or in the file NPM_CONFIG_USERCONFIG names.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); label=$1; where=$2; port=$3; CLI=${CLI:?the built socket-patch binary}
W=$(mktemp -d "$HERE/p.XXXXXX"); mkdir -p "$W/home" "$W/runner-temp" "$W/proj"
RC="@acme-rows:registry=http://127.0.0.1:$port/reg/\n//127.0.0.1:$port/reg/:_authToken=s3cret\n"
UC=()
case $where in
  project) printf "$RC" > "$W/proj/.npmrc";;
  home) printf "$RC" > "$W/home/.npmrc";;
  var)  printf "$RC" > "$W/runner-temp/.npmrc"; UC=(NPM_CONFIG_USERCONFIG="$W/runner-temp/.npmrc");;
esac
printf '{"name":"app","version":"1.0.0","dependencies":{"@acme-rows/pkg":"1.0.0"}}\n' > "$W/proj/package.json"
E=(env -u XDG_CACHE_HOME -u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME -u PNPM_HOME -u NPM_CONFIG_REGISTRY -u npm_config_registry -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig
   NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost HOME="$W/home" CI=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
   SOCKET_NPM_REGISTRY="http://127.0.0.1:$port/npmjs/" "${UC[@]}")
API=(--api-url http://127.0.0.1:18841 --api-token tok --org o --patch-server-url http://127.0.0.1:18841)
LOG=$HERE/$([ "$port" = 18831 ] && echo priv.log || echo squat.log)
entry() { awk "/^  '@acme-rows\/pkg@/{f=1} f&&/resolution:/{print; exit}" "$1" | sed -E 's/^ +//; s/sha512-(.{12})[^}]*/sha512-\1…/; s#127.0.0.1:[0-9]+/patch/npm/[^,}]*#<the patch service>/…/pkg-1.0.0.tgz#' | cut -c1-170; }
asked() { sed -E 's#^(/[a-z]+/)@acme-rows/pkg#\1…#' "$LOG" | sort | uniq -c | awk '{printf "%s×[%s %s %s]  ", $1, $2, $3, $4}'; }
cd "$W/proj"
echo "== $label  (pnpm $(pnpm --version))"
"${E[@]}" pnpm install >"$W/install.out" 2>&1; echo "pnpm install                    exit $?   $(entry pnpm-lock.yaml)"; cp pnpm-lock.yaml "$W/lock.orig"; ls > "$W/files.before"
"${E[@]}" "$CLI" scan --mode hosted --yes "${API[@]}" >"$W/scan.out" 2>&1; echo "scan --mode hosted --yes        exit $?   $(entry pnpm-lock.yaml)"
: > "$LOG"
"${E[@]}" "$CLI" rollback --yes "${API[@]}" >"$W/rollback.out" 2>&1; echo "rollback --yes                  exit $?   $(entry pnpm-lock.yaml)"
grep -iE '^(error|warning)|cannot restore|could not' "$W/rollback.out" | head -3 | cut -c1-330 | sed 's/^/     /'
echo "   the rollback asked: $(asked)"
cmp -s pnpm-lock.yaml "$W/lock.orig" && echo "   the lock: as pnpm wrote it" || { echo "   the lock: NOT as pnpm wrote it"; diff "$W/lock.orig" pnpm-lock.yaml | head -8 | cut -c1-160 | sed 's/^/     /'; }
rm -rf node_modules "$W/home/.local" "$W/home/.cache" "$W/home/Library"; : > "$LOG"
"${E[@]}" pnpm install --frozen-lockfile >"$W/frozen.out" 2>&1; echo "pnpm install --frozen-lockfile  exit $?   $(grep -iE 'ERR_|error|Done in|Already' "$W/frozen.out" | head -2 | tr '\n' ' ' | cut -c1-170)"
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"
