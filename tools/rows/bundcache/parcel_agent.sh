#!/bin/bash
# usage: parcel_agent.sh <work-dir> <socket-patch binary>
# Parcel 2.16.4 (`parcel build`, .parcel-cache kept), left-pad 1.3.0, an
# agent-mode record staged by ../stage.py. Prints whether the emitted bundle
# holds the patched function before the patch, after it with the cache kept,
# and with the cache removed.
# 2026-12-30: Parcel 2.16.4 does not start with @lezer/lr 1.4.13 or 1.4.14
# ("Undefined dialect json specified"), hence the override.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
cd "$W"; mkdir -p src
echo '{"name":"parcel-app","version":"1.0.0","private":true,"source":"src/index.html","dependencies":{"left-pad":"1.3.0"},"devDependencies":{"parcel":"2.16.4"},"overrides":{"@lezer/lr":"1.4.2"}}' > package.json
echo '<!doctype html><html><head><title>t</title></head><body><div id="out"></div><script type="module" src="./main.js"></script></body></html>' > src/index.html
printf "import leftPad from 'left-pad';\ndocument.getElementById('out').textContent = leftPad('7', 3, '0');\n" > src/main.js
printf 'node_modules\ndist\n.parcel-cache\n' > .gitignore; git init -q . 2>/dev/null
npm install --no-audit --no-fund >/dev/null 2>&1
b() { rm -rf dist; npx parcel build --no-source-maps >/dev/null 2>&1; echo "$(ls dist/*.js | xargs -n1 basename) holds the patched function: $(grep -l 'socket-patched-1' dist/*.js 2>/dev/null | wc -l)"; }
echo "build, before any patch: $(b)"
python3 "$STAGE" "$W" "aaaaaaaa-0000-4000-8000-0000000000a1=pkg:npm/left-pad@1.3.0=package/index.js=$W/node_modules/left-pad/index.js=\nmodule.exports = function () { return 'socket-patched-1'; };\n" >/dev/null
"$SP" apply --offline 2>&1 | grep Summary
echo "build, after the patch (.parcel-cache kept): $(b)"
rm -rf .parcel-cache
echo "build, cache removed (control): $(b)"
