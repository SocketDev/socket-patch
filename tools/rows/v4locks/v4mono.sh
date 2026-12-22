#!/bin/bash
# v4mono.sh <tool>: a workspace monorepo installed by <tool> (yarn1|pnpm|bun|npm|pnpm8), left-pad@1.3.0 vendored by socket-patch v4.0.0.
# The root depends on is-odd; packages/a depends on left-pad 1.3.0 directly; packages/b on packages/a and left-pad ^1.3.0.
set -u
T=$1; W=$S/work/v4rows
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
base=$(mktemp -d $W/$T-mono.XXXX); cd "$base"; mkdir -p packages/a packages/b
case $T in
  pnpm|pnpm8) echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}' > package.json; printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml
        echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
        echo '{"name":"b","version":"1.0.0","dependencies":{"a":"workspace:*","left-pad":"^1.3.0"}}' > packages/b/package.json;;
  *) echo '{"name":"app","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"is-odd":"3.0.1"}}' > package.json
        echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
        echo '{"name":"b","version":"1.0.0","dependencies":{"a":"1.0.0","left-pad":"^1.3.0"}}' > packages/b/package.json;;
esac
case $T in
  npm) npm install --silent 2>&1 | tail -2;;
  pnpm) pnpm install --silent 2>&1 | tail -2;;
  pnpm8) node $S/work/pm/node_modules/pnpm8/bin/pnpm.cjs install --silent 2>&1 | tail -2;;
  berry) printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\n' > .yarnrc.yml; : > yarn.lock; YARN_ENABLE_IMMUTABLE_INSTALLS=false node $S/work/pm/node_modules/y4/bin/yarn.js install 2>&1 | tail -1;;
  yarn1) yarn install --silent 2>&1 | grep -v '^warning' | tail -2;;
  bun) bun install 2>&1 | tail -2;;
esac
sp() { env -i PATH="$PATH" HOME="$S/work/home" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 CI=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  "$1" "${@:2}" --cwd "$base" --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT 2>&1 | grep -v 'api-token\|Got: tok\|does not look like'; echo "exit=${PIPESTATUS[0]}"; }
echo "== v4.0.0: scan --mode vendored --yes"
sp $S/work/sp-v4 scan --mode vendored --yes | grep -v '^$\|^===\|^PACKAGE' | cut -c1-400 | tail -9
echo "== files under .socket"; find .socket -type f | sort | head -20
for f in .yarnrc.yml package-lock.json pnpm-lock.yaml yarn.lock bun.lock package.json pnpm-workspace.yaml packages/a/package.json packages/b/package.json; do [ -f $f ] && echo "   $f: $(grep -a -c '\.socket/vendor' $f) line(s) name .socket/vendor"; done
echo "BASE=$base"
