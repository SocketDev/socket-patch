#!/bin/bash
# usage: rspack_agent.sh <work-dir> <socket-patch binary> [managed]
# Rspack 2.4.0, production mode, `cache: { type: 'persistent' }` (the cache
# lands in node_modules/.cache/rspack), left-pad 1.3.0, an agent-mode record
# staged by ../stage.py. Prints what the built bundle prints before the
# patch, after it with the cache kept, with the cache removed, and after a
# rollback. `managed` adds `snapshot: { managedPaths: [] }`: the control for
# the cause.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; SNAP=""; [ "${3:-}" = managed ] && SNAP=", snapshot: { managedPaths: [] }"
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
cd "$W"; mkdir -p src
echo '{"name":"rspack-app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0"},"devDependencies":{"@rspack/core":"2.4.0","@rspack/cli":"2.4.0"}}' > package.json
echo "console.log(require('left-pad')('7', 3, '0'));" > src/index.js
echo "module.exports = { mode: 'production', target: 'node', entry: './src/index.js', cache: { type: 'persistent'$SNAP } };" > rspack.config.js
printf 'node_modules\ndist\n' > .gitignore; git init -q . 2>/dev/null
npm install --no-audit --no-fund >/dev/null 2>&1
b() { npx rspack build 2>&1 | tail -1 >/dev/null; node dist/main.js; }
echo "build, before any patch: $(b)"
python3 "$STAGE" "$W" "aaaaaaaa-0000-4000-8000-0000000000a1=pkg:npm/left-pad@1.3.0=package/index.js=$W/node_modules/left-pad/index.js=\nmodule.exports = function () { return 'socket-patched-1'; };\n" >/dev/null
"$SP" apply --offline 2>&1 | grep Summary
echo "installed copy: $(node -p 'require("left-pad")("7",3,"0")')"
echo "build, after the patch (cache kept): $(b)"
echo "apply --check: $("$SP" apply --check 2>&1 | tail -1)"
echo "vex: $("$SP" vex --product pkg:npm/rspack-app@1.0.0 -O - 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print([[s["vulnerability"]["name"],s["status"]] for s in d["statements"]])')"
echo "apply --json: $("$SP" apply --json --offline 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], d.get("warnings"))')"
rm -rf node_modules/.cache
echo "build, cache removed (control): $(b)"
"$SP" rollback --yes --offline 2>&1 | grep -i 'rolled'
echo "installed copy: $(node -p 'require("left-pad")("7",3,"0")')"
echo "build, after the rollback (the control's cache kept): $(b)"
