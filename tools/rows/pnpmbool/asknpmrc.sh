#!/usr/bin/env bash
# asknpmrc.sh <pnpm-binary> <label> <work-dir> <key> [npmrc|env|ws-env]
# How pnpm reads one boolean setting from .npmrc (default) or the environment, by what it writes.
# key: shared-workspace-lockfile | git-branch-lockfile | lockfile
# env: the value goes in npm_config_<key> and pnpm_config_<key> (ENVFAM=npm|pnpm picks one).
# Prints one line per spelling: the spelling, pnpm's exit, and the locks written.
set -uo pipefail
PN="$1"; LABEL="$2"; WORK="$3"; KEY="$4"; WHERE="${5:-npmrc}"
export CI=1 npm_config_update_notifier=false
unset NPM_CONFIG_USERCONFIG
SPELLINGS=${SPELLINGS:-$'true\nfalse\nTrue\nFALSE\n"false"\n\'false\'\n"true"\nno\noff\nyes\non\n0\n1\n\nnull\nundefined\n"0"\n${V}'}
UND=${KEY//-/_}
i=0
while IFS= read -r sp; do
  i=$((i+1)); P="$WORK/$LABEL-$WHERE-$KEY-$i"; rm -rf "$P"; mkdir -p "$P/packages/a"
  cd "$P"
  printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml
  echo '{"name":"root","version":"1.0.0","private":true}' > package.json
  echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
  if [ "$KEY" = lockfile ]; then
    echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}' > package.json
  fi
  git init -q -b feature . && git -c user.email=a@b.c -c user.name=a commit -q --allow-empty -m init
  envs=()
  if [ "$WHERE" = npmrc ]; then
    printf '%s=%s\n' "$KEY" "$sp" > .npmrc
  else
    case "${ENVFAM:-both}" in
      npm) envs=("npm_config_$UND=$sp");;
      pnpm) envs=("pnpm_config_$UND=$sp");;
      *) envs=("npm_config_$UND=$sp" "pnpm_config_$UND=$sp");;
    esac
  fi
  if [ "$KEY" = lockfile ]; then
    out=$(env V=false "${envs[@]}" "$PN" install --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  else
    out=$(env V=false "${envs[@]}" "$PN" install --lockfile-only --store-dir "$WORK/store-$LABEL" 2>&1); code=$?
  fi
  wrote=$(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')
  err=$(printf '%s' "$out" | grep -m1 -E 'ERR_PNPM|Error|error' | cut -c1-110)
  printf '%-12s exit %s  wrote: %-55s %s\n' "[$sp]" "$code" "${wrote:-nothing}" "$err"
done <<< "$SPELLINGS"
