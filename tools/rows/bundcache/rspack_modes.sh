#!/bin/bash
# usage: rspack_modes.sh <work-dir> <socket-patch binary> <port of ../hapi.py serving left-pad@1.3.0>
# The same project with the cache outside node_modules
# (`storage.directory: .rspack-cache`), so `npm ci` keeps it; a hosted and a
# vendored scan, `npm ci`, the cached build, `vendor --check`, `vex`, and
# the build with the cache removed.
# Start the stand-in first, with a marker that survives the package's own
# last line:
#   HAPI_MARKER="Object.defineProperty(module, 'exports', { get: function () { return function () { return 'socket-patched-1'; }; }, set: function () {} });" \
#     python3 ../hapi.py <port> <log> left-pad@1.3.0 &
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
for m in hosted vendored; do
  P=$W/$m; rm -rf "$P"; mkdir -p "$P/src"; cd "$P"
  echo '{"name":"rspack-app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"},"devDependencies":{"@rspack/core":"2.4.0","@rspack/cli":"2.4.0"}}' > package.json
  echo "console.log(require('left-pad')('7', 3, '0'));" > src/index.js
  echo "const path = require('path'); module.exports = { mode: 'production', target: 'node', entry: './src/index.js', cache: { type: 'persistent', storage: { type: 'filesystem', directory: path.resolve(__dirname, '.rspack-cache') } } };" > rspack.config.js
  printf 'node_modules\ndist\n.rspack-cache\n' > .gitignore; git init -q .
  npm install --no-audit --no-fund >/dev/null 2>&1; git add -A >/dev/null 2>&1; git -c user.email=a@b -c user.name=n commit -qm init
  b() { npx rspack build >/dev/null 2>&1; node dist/main.js; }
  echo "[$m] build, before: $(b)"
  "$SP" scan --mode $m --yes $API >/dev/null 2>&1; echo "[$m] scan exit $?"
  npm ci --no-audit --no-fund >/dev/null 2>&1
  echo "[$m] installed copy after npm ci: $(node -p 'require("left-pad")("7",3,"0")')"
  echo "[$m] build, after scan and npm ci (cache kept): $(b)"
  [ $m = vendored ] && echo "[$m] vendor --check: $("$SP" vendor --check 2>&1 | tail -1)"
  echo "[$m] vex: $("$SP" vex --product pkg:npm/rspack-app@1.0.0 -O - $API 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print([[s["vulnerability"]["name"],s["status"]] for s in d["statements"]])')"
  rm -rf .rspack-cache; echo "[$m] build, cache removed (control): $(b)"
done
