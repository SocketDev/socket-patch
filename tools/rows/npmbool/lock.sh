#!/bin/bash
# lock.sh <npm-bin> <label> <cache-dir>: for each spelling of
# omit-lockfile-registry-resolved in a project .npmrc, whether a real
# `npm install --package-lock-only` writes `resolved` into the lock.
# One line per value: <label> TAB [<raw>] TAB omitted|resolved|error
NPM=$1; LABEL=$2; CACHE=$3
W=$(mktemp -d)
cd "$W" || exit 1
unset NPM_CONFIG_USERCONFIG npm_config_userconfig
export HOME="$W/home"; mkdir -p "$HOME"
export npm_config_cache="$CACHE" npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
row() { # <display> [env assignment]
  rm -f package-lock.json
  echo '{"name":"p","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}' > package.json
  if env $2 "$NPM" install --package-lock-only --prefer-offline >/dev/null 2>"$W/err"; then
    if grep -q '"resolved"' package-lock.json; then a=resolved; else a=omitted; fi
  else a="error: $(head -c 80 "$W/err" | tr '\n' ' ')"; fi
  printf '%s\t[%s]\t%s\n' "$LABEL" "$1" "$a"
}
vals=("" " " "true" "1" "-1" "yes" "False" "FALSE" "no" "off" "0x1" "1e0" "Infinity" "-Infinity" "[a, b]" "0x" "-0x0" "." "-" "e5" "0e" '${UNSET}' "false" "null" "undefined" "0" "-0" "+0" "0.0" ".0" "0." "0e5" "0E-1" "0x0" "0b00" "0o0" "True" "TRUE" "on" "No" "00" "0 " '"false"' "'false'" '"0"' '"true"')
for v in "${vals[@]}"; do
  printf 'omit-lockfile-registry-resolved=%s\n' "$v" > .npmrc
  row "$v" "X=1"
done
for ev in false null undefined "" 0 true; do
  printf 'omit-lockfile-registry-resolved=${V}\n' > .npmrc
  row "\${V}=$ev" "V=$ev"
done
rm -f .npmrc; row "(no .npmrc)" "X=1"
rm -rf "$W"
