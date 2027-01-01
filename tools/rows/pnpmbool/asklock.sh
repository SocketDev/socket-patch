#!/usr/bin/env bash
# asklock.sh <pnpm-binary> <label> <work-dir>: how pnpm reads `lockfile: <spelling>` in
# pnpm-workspace.yaml: does a plain install write pnpm-lock.yaml?
set -uo pipefail
PN="$1"; LABEL="$2"; WORK="$3"; export CI=1; unset NPM_CONFIG_USERCONFIG
SPELLINGS=${SPELLINGS:-$'true\nfalse\nFALSE\n"false"\n\'false\'\n"true"\nno\noff\nyes\n"no"\n0\n~'}
i=0
while IFS= read -r sp; do
  i=$((i+1)); P="$WORK/$LABEL-lockfile-$i"; rm -rf "$P"; mkdir -p "$P"; cd "$P"
  printf 'lockfile: %s\n' "$sp" > pnpm-workspace.yaml
  echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}' > package.json
  out=$("$PN" install --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  printf '%-10s exit %s  lock written: %s  %s\n' "$sp" "$code" "$([ -e pnpm-lock.yaml ] && echo yes || echo no)" "$(printf '%s' "$out" | grep -m1 -E 'ERR_PNPM' | cut -c1-80)"
done <<< "$SPELLINGS"
