#!/usr/bin/env bash
# asklockmix.sh <pnpm-binary> <label> <work-dir>: `lockfile` across the YAML, .npmrc and the
# environment: does a plain install write pnpm-lock.yaml?
set -uo pipefail
PN="$1"; LABEL="$2"; WORK="$3"; export CI=1; unset NPM_CONFIG_USERCONFIG
i=0
row() { local name="$1" ws="$2" rc="$3"; shift 3
  i=$((i+1)); P="$WORK/$LABEL-lockmix-$i"; rm -rf "$P"; mkdir -p "$P"; cd "$P"
  printf '%b' "$ws" > pnpm-workspace.yaml; [ -s pnpm-workspace.yaml ] || rm pnpm-workspace.yaml
  [ -n "$rc" ] && printf '%b' "$rc" > .npmrc
  echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}' > package.json
  out=$(env "$@" "$PN" install --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  printf '%-44s exit %s  lock written: %s  %s\n' "$name" "$code" "$([ -e pnpm-lock.yaml ] && echo yes || echo no)" "$(printf '%s' "$out" | grep -m1 -E 'ERR_PNPM' | cut -c1-80)"
}
row 'control' '' '' A=1
row 'yaml false' 'lockfile: false\n' '' A=1
row 'npmrc false' '' 'lockfile=false\n' A=1
row 'yaml false, env pnpm_config true' 'lockfile: false\n' '' pnpm_config_lockfile=true
row 'yaml true, env pnpm_config false' 'lockfile: true\n' '' pnpm_config_lockfile=false
row 'yaml false, env npm_config true' 'lockfile: false\n' '' npm_config_lockfile=true
row 'npmrc false, env npm_config true' '' 'lockfile=false\n' npm_config_lockfile=true
row 'npmrc true, env npm_config false' '' 'lockfile=true\n' npm_config_lockfile=false
row 'env npm_config false' '' '' npm_config_lockfile=false
row 'env pnpm_config false' '' '' pnpm_config_lockfile=false
row 'npmrc empty value' '' 'lockfile=\n' A=1
row 'npmrc FALSE' '' 'lockfile=FALSE\n' A=1
row 'npmrc 0' '' 'lockfile=0\n' A=1
