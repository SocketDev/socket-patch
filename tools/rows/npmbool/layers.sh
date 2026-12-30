#!/bin/bash
# layers.sh <npm-bin> <label> <cache-dir>: the same question for the other
# layers npm reads the setting from, and for an install over a lock that
# already has `resolved`.
NPM=$1; LABEL=$2; CACHE=$3
W=$(mktemp -d); cd "$W" || exit 1
unset NPM_CONFIG_USERCONFIG npm_config_userconfig
export HOME="$W/home"; mkdir -p "$HOME"
export npm_config_cache="$CACHE" npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
fresh() { rm -rf package-lock.json node_modules .npmrc "$HOME/.npmrc"; echo '{"name":"p","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}' > package.json; }
ans() { if grep -q '"resolved"' package-lock.json; then echo resolved; else echo omitted; fi; }
for v in 0 false 1 true; do
  fresh; npm_config_omit_lockfile_registry_resolved=$v "$NPM" install --package-lock-only --prefer-offline >/dev/null 2>&1
  printf '%s\tenv npm_config_omit_lockfile_registry_resolved=%s\t%s\n' "$LABEL" "$v" "$(ans)"
  fresh; NPM_CONFIG_OMIT_LOCKFILE_REGISTRY_RESOLVED=$v "$NPM" install --package-lock-only --prefer-offline >/dev/null 2>&1
  printf '%s\tenv NPM_CONFIG_OMIT_LOCKFILE_REGISTRY_RESOLVED=%s\t%s\n' "$LABEL" "$v" "$(ans)"
  fresh; "$NPM" install --package-lock-only --prefer-offline --omit-lockfile-registry-resolved=$v >/dev/null 2>&1
  printf '%s\tflag --omit-lockfile-registry-resolved=%s\t%s\n' "$LABEL" "$v" "$(ans)"
  fresh; echo "omit-lockfile-registry-resolved=$v" > "$HOME/.npmrc"; "$NPM" install --package-lock-only --prefer-offline >/dev/null 2>&1
  printf '%s\tuser ~/.npmrc =%s\t%s\n' "$LABEL" "$v" "$(ans)"
done
# an install over a lock that has `resolved`
for v in 0 false true; do
  fresh; "$NPM" install --prefer-offline >/dev/null 2>&1; before=$(ans)
  echo "omit-lockfile-registry-resolved=$v" > .npmrc
  "$NPM" install --prefer-offline >/dev/null 2>&1
  printf '%s\tproject =%s, npm install over a lock with resolved (%s before)\t%s\n' "$LABEL" "$v" "$before" "$(ans)"
done
rm -rf "$W"
