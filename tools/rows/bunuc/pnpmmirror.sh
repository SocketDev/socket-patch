#!/bin/bash
# pnpmmirror.sh <label> <project|home|var|env|pnpmrc|workspace> [mirror-only]
# A pnpm project whose default registry is a mirror with no token (rewritemirror.py on 18811),
# named in the project .npmrc, in ~/.npmrc, in the file NPM_CONFIG_USERCONFIG names, in
# npm_config_registry, in pnpm's own global rc (~/.config/pnpm/rc), or in pnpm-workspace.yaml.
# `mirror-only`: the rollback runs where only loopback answers.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); label=$1; where=$2; net=${3:-open}; CLI=${CLI:?the built socket-patch binary}
W=$(mktemp -d "$HERE/m.XXXXXX"); mkdir -p "$W/home" "$W/runner-temp" "$W/proj"
RC="registry=http://127.0.0.1:${MIRROR_PORT:-18811}/\n"; UC=()
case $where in
  project) printf "$RC" > "$W/proj/.npmrc";;
  home) printf "$RC" > "$W/home/.npmrc";;
  var)  printf "$RC" > "$W/runner-temp/.npmrc"; UC=(NPM_CONFIG_USERCONFIG="$W/runner-temp/.npmrc");;
  env)  UC=(npm_config_registry=http://127.0.0.1:${MIRROR_PORT:-18811}/);;
  pnpmrc) mkdir -p "$W/home/.config/pnpm"; printf "$RC" > "$W/home/.config/pnpm/rc";;
  workspace) printf 'registries:\n  default: http://127.0.0.1:${MIRROR_PORT:-18811}/\n' > "$W/proj/pnpm-workspace.yaml";;
esac
printf '{"name":"app","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}\n' > "$W/proj/package.json"
E=(env -u XDG_CACHE_HOME -u XDG_CONFIG_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME -u PNPM_HOME -u NPM_CONFIG_REGISTRY -u npm_config_registry -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig
   NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost HOME="$W/home" CI=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "${UC[@]}")
DEAD=(); [ "$net" = mirror-only ] && DEAD=(HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9)
API=(--api-url http://127.0.0.1:18821 --api-token tok --org o --patch-server-url http://127.0.0.1:18821)
entry() { awk "/^  is-number@/{f=1} f&&/resolution:/{print; exit}" "$1" | sed -E 's/^ +//; s/sha512-(.{12})[^},]*/sha512-\1…/; s#127.0.0.1:[0-9]+/patch/npm/[^,}]*#<the patch service>/…#' | cut -c1-170; }
cd "$W/proj"
echo "== $label  (pnpm $(pnpm --version); the rollback's network: $net)"
ML=$HERE/mirror.log; : > "$ML"
"${E[@]}" pnpm install >"$W/install.out" 2>&1; echo "pnpm install                    exit $?   $(entry pnpm-lock.yaml)   [pnpm asked the mirror: $(grep -c . "$ML") request(s)]"; cp pnpm-lock.yaml "$W/lock.orig"
"${E[@]}" "$CLI" scan --mode hosted --yes "${API[@]}" >"$W/scan.out" 2>&1; echo "scan --mode hosted --yes        exit $?   $(entry pnpm-lock.yaml)"
: > "$HERE/mirror.log"
"${E[@]}" "${DEAD[@]}" "$CLI" rollback --yes "${API[@]}" >"$W/rollback.out" 2>&1; echo "rollback --yes                  exit $?   $(entry pnpm-lock.yaml)"
grep -iE '^(error|warning)|cannot restore|could not' "$W/rollback.out" | head -3 | cut -c1-300 | sed 's/^/     /'
echo "   the rollback asked the mirror: $(grep -c . "$HERE/mirror.log") request(s) $(awk '{print $1}' "$HERE/mirror.log" | sort -u | tr '\n' ' ')"
cmp -s pnpm-lock.yaml "$W/lock.orig" && echo "   the lock: as pnpm wrote it" || echo "   the lock: NOT as pnpm wrote it"
if [ -n "${COLD:-}" ]; then rm -rf node_modules "$W/home/.local" "$W/home/.cache" "$W/home/Library"
  "${E[@]}" pnpm install --frozen-lockfile >"$W/frozen.out" 2>&1; echo "pnpm install --frozen-lockfile  exit $?   $(grep -iE 'ERR_|Done in' "$W/frozen.out" | head -1 | cut -c1-170)"; fi
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"
