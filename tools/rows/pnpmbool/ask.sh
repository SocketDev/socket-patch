#!/usr/bin/env bash
# ask.sh <pnpm-binary> <label> <work-dir> <setting>
# How pnpm reads one boolean setting of pnpm-workspace.yaml, by what it writes.
# setting: sharedWorkspaceLockfile | gitBranchLockfile | lockfile
# Prints one line per spelling: the spelling, pnpm's exit, and what was written.
set -uo pipefail
PN="$1"; LABEL="$2"; WORK="$3"; SETTING="$4"
export CI=1 npm_config_update_notifier=false
unset NPM_CONFIG_USERCONFIG
SPELLINGS=${SPELLINGS:-$'true\nfalse\nTrue\nFALSE\n"false"\n\'false\'\n"true"\n\'true\'\n"FALSE"\nno\noff\nyes\non\n"no"\n"yes"\n0\n1\n"0"\n~\nnull\n!!bool false\n!!str false\n!!bool "false"'}
i=0
while IFS= read -r sp; do
  i=$((i+1)); P="$WORK/$LABEL-$SETTING-$i"; rm -rf "$P"; mkdir -p "$P/packages/a"
  cd "$P"
  printf 'packages:\n  - "packages/*"\n%s: %s\n' "$SETTING" "$sp" > pnpm-workspace.yaml
  echo '{"name":"root","version":"1.0.0","private":true}' > package.json
  echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
  if [ "$SETTING" = gitBranchLockfile ]; then
    git init -q -b feature . && git -c user.email=a@b.c -c user.name=a commit -q --allow-empty -m init
  fi
  out=$("$PN" install --lockfile-only --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  wrote=$(find . -name 'pnpm-lock*.yaml' -not -path './node_modules/*' | sort | tr '\n' ' ')
  err=$(printf '%s' "$out" | grep -m1 -E 'ERR_PNPM|Error|error' | cut -c1-110)
  printf '%-18s exit %s  wrote: %-50s %s\n' "$sp" "$code" "${wrote:-nothing}" "$err"
done <<< "$SPELLINGS"
