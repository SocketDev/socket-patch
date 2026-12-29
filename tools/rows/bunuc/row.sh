#!/bin/bash
# row.sh <bun> <label> <pkg> key=value...   keys: pnpmrc pbunfig unpmrc gbunfig xnpmrc xbunfig xdg env uc huc ucdir
# (project .npmrc / bunfig.toml, ~/.npmrc, ~/.bunfig.toml, the two under $XDG_CONFIG_HOME, XDG set with nothing in it,
#  a variable (@W@ is the row's scratch root), <root>/uc.npmrc, ~/uc2, an empty directory <root>/ucdir)
# Prints which sink port (the registry) bun asked for <pkg>.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); BUN=$1; label=$2; pkg=$3; shift 3
W=$(mktemp -d "$HERE/w.XXXXXX"); mkdir -p "$W/home" "$W/proj" "$W/xdg"
printf '{"name":"app","version":"1.0.0"}\n' > "$W/proj/package.json"
XDG=""; EXTRA=()
for kv in "$@"; do k=${kv%%=*}; v=${kv#*=}
  case $k in
    pnpmrc) printf '%b' "$v" > "$W/proj/.npmrc";; pbunfig) printf '%b' "$v" > "$W/proj/bunfig.toml";;
    unpmrc) printf '%b' "$v" > "$W/home/.npmrc";; gbunfig) printf '%b' "$v" > "$W/home/.bunfig.toml";;
    xnpmrc) XDG=1; printf '%b' "$v" > "$W/xdg/.npmrc";; xbunfig) XDG=1; printf '%b' "$v" > "$W/xdg/.bunfig.toml";;
    xdg) XDG=1;; env) EXTRA+=("${v//@W@/$W}");;
    uc) printf '%b' "$v" > "$W/uc.npmrc";; huc) printf '%b' "$v" > "$W/home/uc2";; ucdir) mkdir -p "$W/ucdir";;
  esac
done
: > "$HERE/sink.log"
( cd "$W/proj" && env -u BUN_INSTALL -u BUN_INSTALL_GLOBAL_DIR -u XDG_CACHE_HOME -u XDG_CONFIG_HOME -u NPM_CONFIG_REGISTRY -u npm_config_registry -u BUN_CONFIG_REGISTRY ${KEEP_UC:--u NPM_CONFIG_USERCONFIG} -u npm_config_userconfig \
    NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost HOME="$W/home" ${XDG:+XDG_CONFIG_HOME="$W/xdg"} BUN_INSTALL_CACHE_DIR="$W/cache" "${EXTRA[@]}" \
    timeout 60 "$BUN" add "$pkg" >"$W/out" 2>&1 )
hit=$(grep -F "$(printf '%s' "${pkg%@*}" | sed 's|/|%2[fF]|')" "$HERE/sink.log" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
[ -z "$hit" ] && hit=$(awk '{print $1}' "$HERE/sink.log" | sort -u | tr '\n' ' ')
[ -z "$hit" ] && { grep -q 'installed' "$W/out" && hit="npmjs (installed)" || hit="none: $(tail -1 "$W/out" | cut -c1-100)"; }
printf '%-8s %-58s -> %s\n' "$("$BUN" --version)" "$label" "$hit"
rm -rf "$W"
