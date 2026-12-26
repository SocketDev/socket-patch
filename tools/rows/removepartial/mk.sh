#!/bin/bash
# mk.sh <dir>: a real npm project that installs six versions of `ms` in eight copies
# (2.1.3; 2.0.0 below debug 2.6.9, debug 3.1.0 and send 0.16.2; 2.1.1, 1.0.0, 0.7.1 and 0.7.0
# by alias), one offline record each (../stage.py), all applied. BIN names the CLI.
set -e
d=$1; here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$d"; cd "$d"
cat > package.json <<'JSON'
{"name":"rows","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3","debug":"2.6.9","send":"0.16.2","debug3":"npm:debug@3.1.0","ms-old":"npm:ms@0.7.1","ms-070":"npm:ms@0.7.0","ms-100":"npm:ms@1.0.0","ms-211":"npm:ms@2.1.1"}}
JSON
npm install --no-audit --no-fund >/dev/null 2>&1
rec() { echo "$1=pkg:npm/ms@$2=package/index.js=node_modules/$3/index.js=\n// patched\n"; }
python3 "$here/../stage.py" . \
  "$(rec a1111111-1111-4111-8111-111111111111 2.1.3 ms)" \
  "$(rec a2222222-2222-4222-8222-222222222222 2.0.0 debug/node_modules/ms)" \
  "$(rec a3333333-3333-4333-8333-333333333333 0.7.1 ms-old)" \
  "$(rec a4444444-4444-4444-8444-444444444444 1.0.0 ms-100)" \
  "$(rec a5555555-5555-4555-8555-555555555555 0.7.0 ms-070)" \
  "$(rec a6666666-6666-4666-8666-666666666666 2.1.1 ms-211)" >/dev/null
SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$BIN" apply --offline | tail -1
