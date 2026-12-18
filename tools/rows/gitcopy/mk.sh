#!/bin/bash
# mk.sh <tool> <dir> [spec]: a workspace locked by the real tool. The root
# depends on left-pad@1.3.0 from the registry; the member packages/m on a
# fork from the remote of remote.sh, with a made-up credential in its URL.
#   tool: berry (BERRY_JS=<path to yarn.js of @yarnpkg/cli-dist>; not YARN_JS: berry reads a YARN_* variable as a setting), npm, pnpm, yarn1, bun
#   spec: default git+http://ci-user:<token>@127.0.0.1:18440/left-pad.git#v1.3.1
#         tarball: http://ci-user:<token>@127.0.0.1:18440/left-pad-1.3.1.tgz?token=q8Zx7SigValue456
set -eu
TOOL=$1; D=$2; T=s3cr3tT0kenValue123
SPEC=${3:-git+http://ci-user:$T@127.0.0.1:18440/left-pad.git#v1.3.1}
rm -rf "$D"; mkdir -p "$D/packages/m"; cd "$D"
printf '{\n  "name": "m",\n  "version": "0.0.0",\n  "private": true,\n  "dependencies": {\n    "left-pad": "%s"\n  }\n}\n' "$SPEC" > packages/m/package.json
printf '{\n  "name": "app",\n  "version": "0.0.0",\n  "private": true,\n  "workspaces": ["packages/*"],\n  "dependencies": {\n    "left-pad": "1.3.0"\n  }\n}\n' > package.json
case $TOOL in
  berry) printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; : > yarn.lock
         env -u CI YARN_GLOBAL_FOLDER="$D/../.berry-global" node "$BERRY_JS" install >/dev/null;;
  npm)   npm install --silent --no-audit --no-fund;;
  pnpm)  printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml; CI=1 pnpm install --config.virtualStoreType=project >/dev/null;;
  yarn1) yarn install --silent --non-interactive 2>/dev/null;;
  bun)   bun install >/dev/null 2>&1;;
esac
grep -l "$T" yarn.lock package-lock.json pnpm-lock.yaml bun.lock 2>/dev/null | sed 's/^/token in: /'
