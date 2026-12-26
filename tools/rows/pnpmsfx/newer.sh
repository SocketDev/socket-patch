#!/bin/bash
# After sfxrow.sh: project A holds the patched file the store installed and no
# record. A newer patch of the same release is recorded (as a scan would), and
# each command runs over it; then the remedy `rollback` prints, and the one
# that clears the store.
# usage: newer.sh <work dir of sfxrow.sh> <socket-patch binary> [pnpm version]
set -u
W=$(cd "$1" && pwd); BIN=$2; VER=${3:-}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1; unset CI
if [ -n "$VER" ]; then P="npx -y pnpm@$VER"; else P=pnpm; fi
q() { grep -v 'Update\|Changelog\|pnpm add -g\|│\|╭\|╰\|^$\|npm warn'; }
last() { tail -c 40 "$W/a/node_modules/bufferutil/index.js" | tr '\n' ' '; }
mkdir -p "$W/orig" && (cd "$W/orig" && [ -d package ] || { npm pack bufferutil@4.0.8 --silent > /dev/null 2>&1 && tar xzf bufferutil-4.0.8.tgz; })
cd "$W/a"; rm -rf .socket
python3 - "$W/orig/package/index.js" <<'PY'
import hashlib, json, os, sys
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before = open(sys.argv[1], "rb").read(); after = before + b"\n/* socket-patched v2 */\n"
os.makedirs(".socket/blobs", exist_ok=True)
for b in (before, after): open(".socket/blobs/" + gsha(b), "wb").write(b)
json.dump({"patches": {"pkg:npm/bufferutil@4.0.8": {"uuid": "b0000005-1111-4111-8111-000000000005", "purl": "pkg:npm/bufferutil@4.0.8",
  "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-02-01T00:00:00Z",
  "files": {"package/index.js": {"beforeHash": gsha(before), "afterHash": gsha(after)}},
  "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
  "description": "row patch v2", "license": "MIT", "tier": "free"}}}, open(".socket/manifest.json", "w"))
PY
run() { echo "\$ socket-patch $*"; "$BIN" "$@" 2>&1 | sed 's/^/    /'; echo "    exit ${PIPESTATUS[0]}"; }
echo "installed index.js ends: $(last)"
run apply --offline
run apply --check --offline
run vex --offline --product pkg:npm/proj-a@1.0.0
run rollback --offline --yes
echo "--- rollback's remedy: reinstall the package, roll back again"
rm -rf node_modules; $P install --store-dir "$W/store" --frozen-lockfile 2>&1 | q | tail -1; echo "installed index.js ends: $(last)"
"$BIN" rollback --offline --yes > /dev/null 2>&1; echo "rollback again: exit $?"
"$BIN" apply --offline > /dev/null 2>&1; echo "apply again: exit $?"
echo "--- reinstall with the side-effects cache off, pnpm rebuild, then apply"
rm -rf node_modules; $P install --store-dir "$W/store" --frozen-lockfile --config.side-effects-cache=false 2>&1 | q | tail -1; echo "installed index.js ends: $(last)"
$P rebuild --store-dir "$W/store" 2>&1 | q | tail -1
"$BIN" apply --offline > /dev/null 2>&1; echo "apply: exit $?; installed index.js ends: $(last)"
rm -rf "$W/b/node_modules"; (cd "$W/b" && $P install --store-dir "$W/store" --frozen-lockfile 2>&1 | q | tail -1); echo "B, clean reinstall: index.js ends: $(tail -c 40 "$W/b/node_modules/bufferutil/index.js" | tr '\n' ' ')"
