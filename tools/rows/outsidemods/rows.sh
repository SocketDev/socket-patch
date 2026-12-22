#!/bin/bash
# rows.sh <cli> <work-dir> [yarn1|pnpm|berry ...]: a hosted pin over an install that a project file sends outside
# the project. Per tool, three or four projects that differ in one setting (the default folder, one inside the
# project, one that climbs out, an absolute one): the real tool installs has-flag@4.0.0 (for berry, as a
# dependency of supports-color), `scan --mode hosted` pins the lock, and `vex` runs with no reinstall, so the
# installed copy is still the registry's. A row prints where the copy is, the scan's and vex's exit status,
# vex's first lines and the first line of the installed file.
# Needs yarn 1, pnpm and npm on PATH; for berry, BERRY_JS=<yarn.js of `npm i @yarnpkg/cli-dist@<v>`> (not a YARN_ name: berry reads those as settings).
# Starts ../hapi.py on $PORT (18440; berry: PORT+1) and stops what it started.
set -u
SP=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); W=$2; shift 2; ONLY=${*:-yarn1 pnpm berry}
HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18440}; mkdir -p "$W"; W=$(cd "$W" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost HOME=$W/home
mkdir -p "$HOME"
serve() { # serve <port> [berry]
  [ "${2:-}" = berry ] && export HAPI_BERRY=$BERRY_JS
  python3 "$HERE/../hapi.py" "$1" "$W/hapi-$1.log" has-flag@4.0.0 > "$W/hapi-$1.out" 2>&1 & PIDS="${PIDS:-} $!"
  for _ in $(seq 90); do (echo > "/dev/tcp/127.0.0.1/$1") 2>/dev/null && return; sleep 1; done; echo "hapi did not start"; exit 1; }
trap 'kill ${PIDS:-} 2>/dev/null' EXIT
row() { # row <label> <port> <install command...>: run in the project directory
  local label=$1 port=$2; shift 2
  local api="--api-url http://127.0.0.1:$port --api-token tok --org o --patch-server-url http://127.0.0.1:$port"
  "$@" > "$W/$label/install.log" 2>&1; local inst=$?
  local copy; copy=$(cd "$W/$label" && find . -name index.js -path '*has-flag*' -not -path './cache/*' -not -path '*/.yarn/*' | head -1)
  CI=1 "$SP" scan --mode hosted --yes $api > "$W/$label/scan.out" 2>&1; local scan=$?
  CI=1 "$SP" vex --product pkg:generic/app@1 -O "$W/$label/vex.json" $api > "$W/$label/vex.out" 2>&1; local vex=$?
  printf '[%s] install exit %s, copy %s\n  scan exit %s; vex exit %s: %s\n  installed file: %s\n' "$label" "$inst" "$copy" "$scan" "$vex" \
    "$(grep -v 'api-token\|Got: tok' "$W/$label/vex.out" | head -2 | cut -c1-200 | tr '\n' ' ')" "$(head -1 "$W/$label/$copy" | cut -c1-40)"
}
proj() { # proj <label> <dependency>: the project directory, printed
  local d=$W/$1/repo/app; mkdir -p "$d"; printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"%s"}}\n' "$2" > "$d/package.json"; echo "$d"; }
for tool in $ONLY; do case $tool in
yarn1) serve "$PORT"
  for v in default inside outside absolute; do d=$(proj yarn1-$v 'has-flag":"4.0.0'); cd "$d"
    case $v in inside) echo '--modules-folder deps' > .yarnrc;; outside) echo '--modules-folder ../deps' > .yarnrc;; absolute) echo "--modules-folder $W/yarn1-$v/abs-deps" > .yarnrc;; esac
    row yarn1-$v "$PORT" yarn install --cache-folder "$W/yarn1-$v/cache" --silent --no-progress; done;;
pnpm) [ -n "${PIDS:-}" ] || serve "$PORT"
  for v in default inside outside; do d=$(proj pnpm-$v 'has-flag":"4.0.0'); cd "$d"
    case $v in inside) echo 'modules-dir=deps' > .npmrc;; outside) echo 'modules-dir=../deps' > .npmrc;; esac
    row pnpm-$v "$PORT" env CI=1 pnpm install --store-dir "$W/pnpm-$v/cache"; done;;
berry) : "${BERRY_JS:?yarn.js of @yarnpkg/cli-dist}"; serve $((PORT + 1)) berry
  for v in default inside outside; do d=$(proj berry-$v 'supports-color":"7.2.0'); cd "$d"; : > yarn.lock
    printf 'nodeLinker: pnpm\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml
    case $v in inside) echo 'pnpmStoreFolder: store' >> .yarnrc.yml;; outside) echo 'pnpmStoreFolder: ../shared' >> .yarnrc.yml;; esac
    row berry-$v $((PORT + 1)) env YARN_ENABLE_IMMUTABLE_INSTALLS=false node "$BERRY_JS" install; done;;
esac; done
