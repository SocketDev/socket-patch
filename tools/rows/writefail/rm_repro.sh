#!/bin/bash
# rm_repro.sh <cli>: `remove` and `rollback` of one applied npm patch while
# .socket/manifest.json cannot be rewritten (chattr +i; root on ext4).
CLI=$1; top=$(mktemp -d -p "$PWD" rm.XXXX); proj=$top/proj; mkdir -p $proj/node_modules/vuln-pkg $proj/.socket/blobs $top/home
g() { python3 -c "import hashlib,sys; d=sys.argv[1].encode(); print(hashlib.sha256(b'blob %d\0' % len(d) + d).hexdigest())" "$1"; }
B=$'before\n'; A=$'after\n'
printf '%s' "$B" > $proj/node_modules/vuln-pkg/index.js
echo '{"name":"vuln-pkg","version":"1.0.0"}' > $proj/node_modules/vuln-pkg/package.json
echo '{"name":"app","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}' > $proj/package.json
printf '%s' "$A" > $proj/.socket/blobs/$(g "$A"); printf '%s' "$B" > $proj/.socket/blobs/$(g "$B")
cat > $proj/.socket/manifest.json <<M
{"patches":{"pkg:npm/vuln-pkg@1.0.0":{"uuid":"11111111-1111-4111-8111-111111111111","exportedAt":"2024-01-01T00:00:00Z",
"files":{"package/index.js":{"beforeHash":"$(g "$B")","afterHash":"$(g "$A")"}},
"vulnerabilities":{"GHSA-aaaa-bbbb-cccc":{"cves":["CVE-2024-0001"],"summary":"s","severity":"high","description":"d"}},
"description":"Patch","license":"MIT","tier":"free"}}}
M
E="env -i PATH=$PATH HOME=$top/home SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1"
sp() { $E $CLI "$@" --cwd $proj; }
state() { echo "   index.js: $(cat $proj/node_modules/vuln-pkg/index.js); records: $(python3 -c "import json;print(len(json.load(open('$proj/.socket/manifest.json'))['patches']))")"; }
for cmd in "remove pkg:npm/vuln-pkg@1.0.0" "rollback"; do
  sp apply --offline >/dev/null 2>&1; echo "== patched:"; state
  chattr +i $proj/.socket/manifest.json
  echo "\$ socket-patch $cmd --offline --yes --json"
  sp $cmd --offline --yes --json 2>&1 | python3 -c "
import json,sys
e=json.load(sys.stdin)
print('   status:', e['status'], '| events:', [(v['action'], v.get('purl')) for v in e['events']], '| summary.rolledBack:', e['summary']['rolledBack'])
print('   error:', e.get('error'), '| warnings:', [(w['code'], w['detail'][:150]) for w in e.get('warnings', [])])"
  echo "   exit ${PIPESTATUS[0]}"; state
  chattr -i $proj/.socket/manifest.json
done
sp apply --offline >/dev/null 2>&1
chattr +i $proj/.socket/manifest.json
echo "\$ socket-patch remove pkg:npm/vuln-pkg@1.0.0 --offline --yes"; sp remove pkg:npm/vuln-pkg@1.0.0 --offline --yes 2>&1 | sed 's/^/   /'; echo "   exit ${PIPESTATUS[0]}"
chattr -i $proj/.socket/manifest.json
sp apply --offline >/dev/null 2>&1
chattr +i $proj/.socket/manifest.json
echo "\$ socket-patch rollback --offline --yes"; sp rollback --offline --yes 2>&1 | sed "s#$top#<tmp>#g; s/^/   /"; echo "   exit ${PIPESTATUS[0]}"
chattr -i $proj/.socket/manifest.json
echo "== the way out, after the failed remove (manifest writable again):"
sp apply --offline >/dev/null 2>&1; chattr +i $proj/.socket/manifest.json; sp remove pkg:npm/vuln-pkg@1.0.0 --offline --yes >/dev/null 2>&1; chattr -i $proj/.socket/manifest.json; state
echo "\$ socket-patch apply --offline --check"; sp apply --offline --check 2>&1 | sed "s#$top#<tmp>#g; s/^/   /" | head -4
echo "\$ socket-patch remove pkg:npm/vuln-pkg@1.0.0 --offline --yes"; sp remove pkg:npm/vuln-pkg@1.0.0 --offline --yes 2>&1 | sed 's/^/   /'; echo "   exit ${PIPESTATUS[0]}"; state
rm -rf $top
