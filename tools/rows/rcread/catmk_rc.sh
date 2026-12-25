#!/bin/bash
# catmk.sh <tool> <variant> <dir>: a workspace locked by the real tool in which packages/a declares
# left-pad through the catalog (1.3.0). variant `only`: nothing else declares it; `shared`:
# packages/b declares the plain range ^1.3.0 too.   tool: pnpm | bun | berry
set -eu
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
tool=$1; variant=$2; d=$3; YB="node ${YARN_BERRY:-$S/yb/node_modules/@yarnpkg/cli-dist/bin/yarn.js}"
mkdir -p $d/proj/packages/a $d/proj/packages/b; cd $d/proj
echo '{"name":"a","version":"1.0.0","private":true,"dependencies":{"left-pad":"catalog:"}}' > packages/a/package.json
if [ $variant = shared ]; then echo '{"name":"b","version":"1.0.0","private":true,"dependencies":{"left-pad":"^1.3.0"}}' > packages/b/package.json
else echo '{"name":"b","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}' > packages/b/package.json; fi
case $tool in
  pnpm) echo '{"name":"app","version":"1.0.0","private":true}' > package.json
        printf 'packages:\n  - "packages/*"\ncatalog:\n  left-pad: 1.3.0\n' > pnpm-workspace.yaml
        CI=1 pnpm install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1 ;;
  bun)  echo '{"name":"app","version":"1.0.0","private":true,"workspaces":{"packages":["packages/*"],"catalog":{"left-pad":"1.3.0"}}}' > package.json
        BUN_INSTALL_CACHE_DIR=$d/cache bun install > $d/install.log 2>&1 ;;
  berry) echo '{"name":"app","version":"1.0.0","private":true,"workspaces":["packages/*"]}' > package.json
        printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n%scatalog:\n  left-pad: 1.3.0\n' "${RC_EXTRA:-}" > .yarnrc.yml; : > yarn.lock
        env -u CI YARN_GLOBAL_FOLDER=$d/global $YB install > $d/install.log 2>&1 ;;
esac || { echo "INSTALL FAILED"; tail -8 $d/install.log; exit 1; }
mkdir -p $d/orig; tar cf - --exclude=node_modules --exclude=.yarn --exclude=.git . | (cd $d/orig && tar xf -)
echo "$tool $variant: $(ls | tr '\n' ' ')"; grep -n -i -m6 'catalog\|left-pad' pnpm-lock.yaml bun.lock yarn.lock 2>/dev/null | cut -c1-160
