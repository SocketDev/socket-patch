#!/bin/bash
# moddir.sh <work-dir> <cli>: spellings of pnpm's modules directory setting
# (`modules-dir` in .npmrc, `modulesDir` in pnpm-workspace.yaml) through a
# real `pnpm install`, then an offline agent `apply` of a hand-written
# left-pad record. One line per spelling: where pnpm installed, and whether
# `apply` patched that copy. Needs pnpm, the npm registry and ../stage.py.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd); i=0
while IFS='|' read -r file text; do
  i=$((i+1)); d=$W/s$i; rm -rf "$d"; mkdir -p "$d"; cd "$d"
  printf '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n' > package.json; printf "$text" > "$file"
  MD=deps CI=1 pnpm install --silent >/dev/null 2>&1; code=$?
  where=none; [ -e node_modules/left-pad/index.js ] && where=node_modules; [ -e deps/left-pad/index.js ] && where=deps
  res="-"
  if [ $where != none ]; then
    real=$(readlink -f $where/left-pad/index.js)
    python3 "$HERE/../stage.py" "$d" "11111111-1111-4111-8111-111111111111=pkg:npm/left-pad@1.3.0=package/index.js=$real=\n// socket-patch: patched\n" >/dev/null
    MD=deps SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" apply --offline >/dev/null 2>&1
    res="apply exit=$? patched=$(grep -c 'socket-patch: patched' "$real")"
  fi
  printf '%-20s %-42s pnpm exit=%s into %-12s %s\n' "$file" "$(printf "$text" | tr '\n' '~')" $code $where "$res"
done <<'ROWS'
.npmrc|modules-dir=deps\n
.npmrc|modules_dir=deps\n
.npmrc|modulesDir=deps\n
.npmrc|MODULES-DIR=deps\n
.npmrc|modules-dir = "deps"\n
.npmrc|modules-dir='deps'\n
.npmrc|modules-dir=${MD}\n
.npmrc|modules-dir=deps ; note\n
.npmrc|modules-dir=deps # note\n
.npmrc|modules-dir=other\nmodules-dir=deps\n
.npmrc|modules-dir[]=deps\n
.npmrc|[sec]\nmodules-dir=deps\n
.npmrc|  modules-dir=deps\n
.npmrc|modules-dir=./deps/\n
pnpm-workspace.yaml|modulesDir: deps\n
pnpm-workspace.yaml|modules-dir: deps\n
pnpm-workspace.yaml|modules_dir: deps\n
pnpm-workspace.yaml|modulesDir: ${MD}\n
pnpm-workspace.yaml|modulesDir: ./deps/\n
pnpm-workspace.yaml|"modulesDir": "deps"\n
pnpm-workspace.yaml|modulesDir: other\nmodulesDir: deps\n
pnpm-workspace.yaml|{modulesDir: deps}\n
pnpm-workspace.yaml|modulesDir:\n  deps\n
pnpm-workspace.yaml|modulesDir: >-\n  deps\n
ROWS
