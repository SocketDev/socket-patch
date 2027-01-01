#!/bin/bash
# berry.sh <new-work-dir> <cli> <vendored|hosted> <yarn.js>: the usual Docker dependency layer
# of a Yarn berry project before and after a scan (#2489's "Not run" line). left-pad@1.3.0
# against ../hapi.py. The layer is `COPY package.json yarn.lock .yarnrc.yml ./` alone in an
# empty directory, then `yarn install --immutable` on a cache and a home of its own; then the
# same with every other file the scan wrote copied first.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=$3; YJS=$4; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8761}; HAPI=${HAPI:-$HERE/../hapi.py}; PKG=left-pad@1.3.0
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 DO_NOT_TRACK=1
unset CI
Y() { node "$YJS" "$@"; }
HAPI_BERRY=$YJS python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT
for i in $(seq 240); do [ "$(wc -l < "$W/api.out")" -ge 1 ] && break; sleep 0.5; done; sleep 1
mkdir -p "$W/proj" "$W/home0" && cd "$W/proj" && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"}}\n' > package.json
printf 'nodeLinker: node-modules\nenableGlobalCache: false\nunsafeHttpWhitelist: ["127.0.0.1"]\nenableTelemetry: false\n' > .yarnrc.yml
printf 'node_modules/\n.yarn/cache/\n.yarn/install-state.gz\n' > .gitignore
: > yarn.lock
HOME=$W/home0 Y install > "$W/inst.log" 2>&1; echo "== yarn $(Y --version), $PKG, $MODE; install exit $?"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
n=0
layer() { # layer <label> [extra files...]
  n=$((n+1)); local L=$1 K=$W/layer$n out rc; shift
  mkdir -p "$K" "$W/home$n"; cp package.json yarn.lock .yarnrc.yml "$K/"
  for f in "$@"; do mkdir -p "$K/$(dirname "$f")"; cp -a "$f" "$K/$f"; done
  out=$(cd "$K" && HOME=$W/home$n Y install --immutable 2>&1); rc=$?
  m=absent; [ -e "$K/node_modules/left-pad/index.js" ] && { grep -q 'socket-patched' "$K/node_modules/left-pad/index.js" && m=PATCHED || m=upstream; }
  printf '  [%s] COPY package.json yarn.lock .yarnrc.yml%s; yarn install --immutable: exit %s  %s | installed copy: %s\n' "$L" "${1:+ and $*}" "$rc" "$(printf '%s' "$out" | grep -E 'YN0001|YN0028|YN0009|YN0035|YN0013|Error|ENOENT|Done' | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-420)" "$m"
  printf '%s\n' "$out" > "$W/layer$n.log"
}
layer before
out=$(env HOME=$W/home0 "$BIN" scan --mode $MODE --yes --cwd "$W/proj" --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT 2>&1); code=$?
printf '%s\n' "$out" > "$W/scan.log"
echo "  scan --mode $MODE: exit $code; $(printf '%s\n' "$out" | grep -m1 -E 'Vendored|Switched|hosted' | cut -c1-110); Docker or image in the output: $(printf '%s\n' "$out" | grep -c -i -E 'docker|image'); changed: $(git status --short | tr '\n' ' ')"
echo "  the lock's left-pad: $(grep -A4 '^"left-pad' yarn.lock | grep -E 'resolution|checksum' | tr -s ' ' | tr '\n' ' ' | cut -c1-260)"
echo "  the rc file now: $(tr '\n' ';' < .yarnrc.yml | cut -c1-300)"
layer "$MODE"
extra=$(git status --short | awk '{print $2}' | grep -v -E '^(yarn.lock|package.json|.yarnrc.yml)$' | sed 's#/$##' | tr '\n' ' ')
[ -n "$extra" ] && layer "$MODE+copy" $extra
