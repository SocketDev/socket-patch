#!/bin/bash
# docker.sh <work-dir> <cli>: Turborepo's Docker recipe as a real `docker build --network none` on
# node:22-slim (pull it first; dockerd must run), over an npm workspace whose apps/web depends on
# PKG alone, after `scan --mode vendored` against ../hapi.py: the recipe as documented (a stage
# that runs `turbo prune web --docker`, a stage that copies out/json, runs `npm ci`, then copies
# out/full), and the same with `COPY --from=<prune stage> /app/.socket/vendor ./.socket/vendor`
# before the install. The turbo binary is copied into the build context, as the image has no network.
# TURBOBIN=<the platform binary, node_modules/@turbo/linux-64/bin/turbo>; PKG; PORT (default 8761).
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8761}; HAPI=${HAPI:-$HERE/../hapi.py}; PKG=${PKG:-left-pad@1.3.0}; PN=${PKG%@*}; PV=${PKG##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1
cd "$W"; python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir -p proj/apps/web proj/packages/ui proj/.tools && cd proj && git init -q .
printf '{"name":"mono","version":"1.0.0","private":true,"workspaces":["apps/*","packages/*"],"packageManager":"npm@%s"}\n' "$(npm --version)" > package.json
printf '{"$schema":"https://turborepo.com/schema.json","tasks":{"build":{"dependsOn":["^build"]}}}\n' > turbo.json
printf '{"name":"web","version":"1.0.0","private":true,"dependencies":{"%s":"%s","@repo/ui":"*"}}\n' $PN $PV > apps/web/package.json
printf '{"name":"@repo/ui","version":"1.0.0","private":true,"main":"index.js"}\n' > packages/ui/package.json
echo 'module.exports = 1' > packages/ui/index.js
printf 'node_modules/\nout/\n.turbo/\n.tools/\n' > .gitignore; printf 'node_modules\nout\n.git\n' > .dockerignore
cp "$TURBOBIN" .tools/turbo
npm install --no-audit --no-fund > "$W/inst.log" 2>&1; G add -A >/dev/null 2>&1; G commit -qm init
env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" scan --mode vendored --yes > "$W/scan.out" 2>&1; RC=$?; echo "== npm $(npm --version), $PKG: scan --mode vendored exit $RC"; grep -v 'SOCKET_API_TOKEN\|Got: tok' "$W/scan.out" | sed 's/^/    /'
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
df() { cat > Dockerfile <<D
FROM node:22-slim AS base

FROM base AS prepare
WORKDIR /app
COPY . .
RUN ./.tools/turbo prune web --docker

FROM base AS installer
WORKDIR /app
COPY --from=prepare /app/out/json/ .
$1
RUN npm ci --no-audit --no-fund
COPY --from=prepare /app/out/full/ .
RUN head -1 node_modules/$PN/index.js
D
}
build() { docker build --network none --no-cache --progress plain -t tp-row:$1 . > "$W/build-$1.log" 2>&1; echo "  \$ docker build --network none . ($2)   exit $?"; grep -i 'npm error\|ERROR:\|socket-patched\|^#[0-9]* \[.*RUN\|DONE\|use strict\|WTFPL' "$W/build-$1.log" | grep -v 'npm error A complete log\|npm error errno\|npm error enoent' | cut -c1-260 | sed 's/^/    /'; }
df ""; build plain "the recipe as documented"
df "COPY --from=prepare /app/.socket/vendor ./.socket/vendor"; build remedy "with COPY --from=prepare /app/.socket/vendor ./.socket/vendor before the install"
docker image rm -f tp-row:plain tp-row:remedy > /dev/null 2>&1
