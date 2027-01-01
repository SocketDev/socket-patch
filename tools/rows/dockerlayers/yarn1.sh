#!/bin/bash
# yarn1.sh <new-work-dir> <cli> <vendored|hosted>: the usual Docker dependency layer of a Yarn
# classic project before and after a scan (#2489's "Not run" line). left-pad@1.3.0 against
# ../hapi.py. The layer is `COPY package.json yarn.lock ./` alone in an empty directory, then
# `yarn install --frozen-lockfile` on a cache of its own; then the same with every other file
# the scan wrote (`.socket/vendor`, or the rc files) copied first.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8753}; HAPI=${HAPI:-$HERE/../hapi.py}; PKG=left-pad@1.3.0
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 DO_NOT_TRACK=1 CI=1
python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
mkdir -p "$W/proj" && cd "$W/proj" && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > package.json
printf 'node_modules/\n' > .gitignore
YARN_CACHE_FOLDER=$W/cache/y0 yarn install > "$W/inst.log" 2>&1; echo "== yarn $(yarn --version), $PKG, $MODE; install exit $?"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
n=0
layer() { # layer <label> [extra files...]
  n=$((n+1)); local L=$1 K=$W/layer$n out rc; shift
  mkdir -p "$K"; cp package.json yarn.lock "$K/"
  for f in "$@"; do mkdir -p "$K/$(dirname "$f")"; cp -a "$f" "$K/$f"; done
  out=$(cd "$K" && YARN_CACHE_FOLDER=$W/cache/y$n yarn install --frozen-lockfile 2>&1); rc=$?
  m=absent; [ -e "$K/node_modules/left-pad/index.js" ] && { grep -q 'socket-patched' "$K/node_modules/left-pad/index.js" && m=PATCHED || m=upstream; }
  printf '  [%s] COPY package.json yarn.lock%s; yarn install --frozen-lockfile: exit %s  %s | installed copy: %s\n' "$L" "${1:+ and $*}" "$rc" "$(printf '%s' "$out" | grep -E '^error|ENOENT|Done in' | head -2 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-330)" "$m"
}
layer before
out=$(env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" scan --mode $MODE --yes --cwd "$W/proj" 2>&1); code=$?
echo "  scan --mode $MODE: exit $code; $(printf '%s\n' "$out" | grep -m1 -E 'Vendored|Switched|hosted' | cut -c1-110); Docker or image in the output: $(printf '%s\n' "$out" | grep -c -i -E 'docker|image'); changed: $(git status --short | tr '\n' ' ')"
echo "  the lock's left-pad: $(grep -A3 '^left-pad' yarn.lock | grep resolved | tr -s ' ' | sed 's|#[0-9a-f]\{40\}|#<sha1>|' | cut -c1-200)"
layer "$MODE"
extra=$(git status --short | awk '{print $2}' | grep -v -E '^(yarn.lock|package.json)$' | sed 's#/$##' | tr '\n' ' ')
[ -n "$extra" ] && layer "$MODE+copy" $extra
