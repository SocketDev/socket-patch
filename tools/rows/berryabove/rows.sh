#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: a hosted pin over a Yarn berry install whose rc file sits above the
# repository root. Each row is a `git init` checkout at <work>/<row>/outer/repo; berry (pnpm or node-modules
# linker) installs has-flag@4.0.0 as a dependency of supports-color@7.2.0 with the row's rc files in place.
# The lock is pinned by `scan --mode hosted` with the outer rc moved aside (the pin a colleague pushed: the
# scan refuses below such a file), the outer rc comes back, and `vex` runs with no reinstall, so the installed
# copy is still the registry's. A row prints where the copy is, the exit statuses and vex's first lines.
# Rows: own-default own-store (controls, no rc above), above-unrelated, above-linker-pnpm, above-linker-nm,
# above-store (the outer rc names a store inside the project), above-store-out (a store beside the checkout).
# Needs BERRY_JS=<yarn.js of `npm i @yarnpkg/cli-dist@<v>`> (not a YARN_ name). Starts ../hapi.py on $PORT.
set -u
SP=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); W=$2; shift 2
ONLY=${*:-own-default own-store above-unrelated above-linker-pnpm above-linker-nm above-store above-store-out}
HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18460}; mkdir -p "$W"; W=$(cd "$W" && pwd)
: "${BERRY_JS:?yarn.js of @yarnpkg/cli-dist}"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost HOME=$W/home
mkdir -p "$HOME"
HAPI_BERRY=$BERRY_JS python3 "$HERE/../hapi.py" "$PORT" "$W/hapi.log" has-flag@4.0.0 > "$W/hapi.out" 2>&1 & PID=$!
trap 'kill $PID 2>/dev/null' EXIT
for _ in $(seq 90); do (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 1; done
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
BASE='enableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n'
for row in $ONLY; do
  outer=$W/$row/outer; d=$outer/repo; mkdir -p "$d"; cd "$d"; git init -q .
  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"supports-color":"7.2.0"}}\n' > package.json; : > yarn.lock
  case $row in
    own-default)       printf "nodeLinker: pnpm\n$BASE" > .yarnrc.yml;;
    own-store)         printf "nodeLinker: pnpm\npnpmStoreFolder: store\n$BASE" > .yarnrc.yml;;
    above-unrelated)   printf "nodeLinker: pnpm\npnpmStoreFolder: store\n$BASE" > .yarnrc.yml; printf 'enableColors: false\n' > "$outer/.yarnrc.yml";;
    above-linker-pnpm) printf "$BASE" > .yarnrc.yml; printf 'nodeLinker: pnpm\n' > "$outer/.yarnrc.yml";;
    above-linker-nm)   printf "$BASE" > .yarnrc.yml; printf 'nodeLinker: node-modules\n' > "$outer/.yarnrc.yml";;
    above-store)       printf "nodeLinker: pnpm\n$BASE" > .yarnrc.yml; printf 'pnpmStoreFolder: repo/store\n' > "$outer/.yarnrc.yml";;
    above-store-out)   printf "nodeLinker: pnpm\n$BASE" > .yarnrc.yml; printf 'pnpmStoreFolder: shared\n' > "$outer/.yarnrc.yml";;
  esac
  YARN_ENABLE_IMMUTABLE_INSTALLS=false node "$BERRY_JS" install > "$W/$row/install.log" 2>&1; inst=$?
  copy=$(cd "$outer" && find . -name index.js -path '*has-flag*' -not -path '*/.yarn/*' | head -1)
  [ -f "$outer/.yarnrc.yml" ] && mv "$outer/.yarnrc.yml" "$W/$row/outer-rc"
  CI=1 "$SP" scan --mode hosted --yes $API > "$W/$row/scan.out" 2>&1; scan=$?
  [ -f "$W/$row/outer-rc" ] && mv "$W/$row/outer-rc" "$outer/.yarnrc.yml"
  pinned=$(grep -c '127.0.0.1' yarn.lock)
  CI=1 "$SP" vex --product pkg:generic/app@1 -O "$W/$row/vex.json" $API > "$W/$row/vex.out" 2>&1; vex=$?
  status=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(",".join(s["status"] for s in d["statements"]))' "$W/$row/vex.json" 2>/dev/null || echo 'no document')
  printf '[%-17s] install exit %s, copy outer/%s (%s)\n  scan exit %s, lock lines naming the host: %s | vex exit %s  %s | %s\n' "$row" "$inst" "${copy#./}" \
    "$(head -1 "$outer/$copy" | cut -c1-24)" "$scan" "$pinned" "$vex" "$status" "$(grep -v 'api-token\|Got: tok' "$W/$row/vex.out" | head -2 | cut -c1-230 | tr '\n' ' ')"
done
