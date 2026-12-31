#!/bin/bash
# rows.sh <cli> <work dir>: agent `apply --offline` over a file whose name is 204, 205 and 240 bytes.
# A stage is `.socket-stage-<name>-<uuid>` (51 bytes more than the name), so 204 is the longest
# name a 255-byte NAME_MAX takes. Prints the exit, the event and whether the file changed.
CLI=$1; W=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
for n in 204 205 240; do
  P=$W/p$n; rm -rf "$P"; mkdir -p "$P/node_modules/longpkg"; cd "$P"
  echo '{"name":"app","version":"1.0.0","dependencies":{"longpkg":"1.0.0"}}' > package.json
  echo '{"name":"longpkg","version":"1.0.0","main":"index.js"}' > node_modules/longpkg/package.json
  echo '{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"longpkg":"1.0.0"}},"node_modules/longpkg":{"version":"1.0.0","resolved":"https://registry.npmjs.org/longpkg/-/longpkg-1.0.0.tgz","integrity":"sha512-AAAA"}}}' > package-lock.json
  f=$(python3 -c "n=$n; p='f%d-'%n; print(p+'x'*(n-len(p)-3)+'.js')"); echo "module.exports = $n;" > "node_modules/longpkg/$f"
  python3 "$HERE/../stage.py" . "11111111-1111-4111-8111-111111111$n=pkg:npm/longpkg@1.0.0=package/$f=node_modules/longpkg/$f=// patched\n" > /dev/null
  "$CLI" apply --offline --json > out.json 2> err.txt; code=$?
  echo "$n bytes: exit $code; $(python3 -c "import json;d=json.load(open('out.json'));e=d['events'][0];print(e['action'],e.get('errorCode'),(e.get('error') or '')[-40:])"); file ends: $(tail -c 11 "node_modules/longpkg/$f" | tr '\n' ' '); leftovers: $(ls -a node_modules/longpkg | grep -c socket)"
done
