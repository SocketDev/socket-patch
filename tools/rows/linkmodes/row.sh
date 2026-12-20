#!/bin/bash
# usage: row.sh <work-dir> <cli> [uv|bun|yarn ...]
# Agent mode over installs that link each file into a cache every project
# of the account shares: uv `link-mode = "symlink"`, Bun
# `--backend=symlink`, Yarn berry `nmMode: hardlinks-global`. Two projects
# per tool, `a` and `b`, on one cache. In `a`: `apply --offline`, which
# copies hold the patch (a's, the cache's, b's) and what kind of file each
# is, `apply --check`, `vex`, the tool's own install again, `rollback`,
# the copies again.
set -u
W=${1:?work dir}; SP=${2:?cli}; shift 2; TOOLS=${*:-uv bun yarn}
HERE=$(cd "$(dirname "$0")" && pwd)
export HOME=$W/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
export UV_CACHE_DIR=$W/home/uvcache BUN_INSTALL_CACHE_DIR=$W/home/buncache YARN_ENABLE_TELEMETRY=0
MARK='\n// SOCKET_PATCHED\n'; PYMARK='\n# SOCKET_PATCHED\n'
mkdir -p "$W/home"
kind() { if [ -L "$1" ]; then echo "symlink -> $(readlink "$1" | sed "s|$W/||")"; else echo "file, $(stat -c %h "$1") link(s)"; fi; }
state() { for f in "$@"; do printf '   %-58s %s marker line(s); %s\n' "${f#$W/}" "$(grep -c SOCKET_PATCHED "$f" 2>/dev/null)" "$(kind "$f")"; done; }
run() { # <purl> <key> <file in a> <cache copy> <file in b> <mark> <product> <reinstall command...>
  local purl=$1 key=$2 fa=$3 cache=$4 fb=$5 mark=$6 product=$7; shift 7
  echo "   before:"; state "$fa" "$cache" "$fb"
  python3 "$HERE/../stage.py" . "eeeeeeee-0000-4000-8000-0000000000aa=$purl=$key=$fa=$mark" >/dev/null
  "$SP" apply --offline 2>&1 | tail -2 | sed 's/^/   | /'; echo "   apply exit ${PIPESTATUS[0]}"; state "$fa" "$cache" "$fb"
  "$SP" apply --check --offline 2>&1 | tail -1 | sed 's/^/   check: /'
  "$SP" vex --offline --product "$product" 2>&1 | grep -oE '"status": *"[a-z_]+"|Error.*|Warning.*' | head -2 | sed 's/^/   vex: /'
  "$@" 2>&1 | tail -2 | sed 's/^/   reinstall: /'; echo "   after the tool's install:"; state "$fa" "$cache" "$fb"
  "$SP" rollback --offline --yes 2>&1 | tail -1 | sed 's/^/   | /'; echo "   after rollback:"; state "$fa" "$cache" "$fb"
}
for tool in $TOOLS; do case $tool in
uv)
  for p in a b; do rm -rf "$W/uv-$p"; mkdir -p "$W/uv-$p"; cd "$W/uv-$p"
    printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["six==1.16.0"]\n\n[tool.uv]\nlink-mode = "symlink"\n' > pyproject.toml
    uv sync -q 2>&1 | tail -2; done
  cd "$W/uv-a"; SA=$(echo "$W"/uv-a/.venv/lib/python*/site-packages/six.py); SB=$(echo "$W"/uv-b/.venv/lib/python*/site-packages/six.py)
  echo "== uv $(uv --version | cut -d' ' -f2), link-mode = symlink"
  run pkg:pypi/six@1.16.0 six.py "$SA" "$(readlink -f "$SA")" "$SB" "$PYMARK" pkg:generic/rowapp@0.1.0 uv sync ;;
bun)
  for p in a b; do rm -rf "$W/bun-$p"; mkdir -p "$W/bun-$p"; cd "$W/bun-$p"
    printf '{"name":"rowapp","version":"0.1.0","dependencies":{"left-pad":"1.3.0"}}\n' > package.json
    bun install --backend=symlink 2>&1 | tail -1; done
  cd "$W/bun-a"; FA=$W/bun-a/node_modules/left-pad/index.js; FB=$W/bun-b/node_modules/left-pad/index.js
  echo "== bun $(bun --version), --backend=symlink"
  run pkg:npm/left-pad@1.3.0 package/index.js "$FA" "$(readlink -f "$FA")" "$FB" "$MARK" pkg:generic/rowapp@0.1.0 bun install --backend=symlink ;;
yarn)
  YB="node ${YARN_BERRY:?the yarn.js of npm i @yarnpkg/cli-dist@<v>}"; unset YARN_BERRY # Yarn reads YARN_* as settings
  for p in a b; do rm -rf "$W/yarn-$p"; mkdir -p "$W/yarn-$p"; cd "$W/yarn-$p"
    printf '{"name":"rowapp","version":"0.1.0","dependencies":{"left-pad":"1.3.0"}}\n' > package.json
    printf 'nodeLinker: node-modules\nnmMode: hardlinks-global\nenableTelemetry: false\n' > .yarnrc.yml; : > yarn.lock
    $YB install 2>&1 | tail -1; done
  cd "$W/yarn-a"; FA=$W/yarn-a/node_modules/left-pad/index.js; FB=$W/yarn-b/node_modules/left-pad/index.js
  INO=$(stat -c %i "$FA"); STORE=$(find "$HOME/.yarn" -inum "$INO" 2>/dev/null | head -1)
  echo "== yarn $($YB --version), nmMode: hardlinks-global (the store copy: ${STORE#$W/})"
  run pkg:npm/left-pad@1.3.0 package/index.js "$FA" "${STORE:-/nonexistent}" "$FB" "$MARK" pkg:generic/rowapp@0.1.0 $YB install ;;
esac; done
