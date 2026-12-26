#!/bin/bash
# rows.sh <tree from mk.sh> <work dir>: one version's rollback fails; what `remove` and
# `rollback` then report and leave. BIN names the CLI. FAIL=edit (default: a line added to the
# 1.0.0 copy, so it holds neither side), FAIL=immutable (chattr +i), FAIL=blob (its before-blob
# deleted; the gate stops before any file changes).
tree=$1; W=$2; export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
mk() { rm -rf "$W/t"; cp -a "$tree" "$W/t"; cd "$W/t"
  case "${FAIL:-edit}" in
    edit) echo "// local edit" >> node_modules/ms-100/index.js;;
    immutable) chattr +i node_modules/ms-100/index.js;;
    blob) rm ".socket/blobs/$(python3 -c "import json; print(json.load(open('.socket/manifest.json'))['patches']['pkg:npm/ms@1.0.0']['files']['package/index.js']['beforeHash'])")";;
  esac; }
state() { echo "   records: $(python3 -c "import json; print(len(json.load(open('.socket/manifest.json'))['patches']))")  patched copies: $(grep -l '^// patched' $(find node_modules -path '*ms*/index.js') 2>/dev/null | wc -l) of 8"
  chattr -i node_modules/ms-100/index.js 2>/dev/null; }
env() { python3 -c "
import json,sys; d=json.load(sys.stdin); ev={}
for e in d['events']: k=e['action']+('/'+e['errorCode'] if e.get('errorCode') else ''); ev[k]=ev.get(k,0)+1
print('   status:', d['status'], '| events:', ev or '[]', '| summary:', {k:v for k,v in d['summary'].items() if v} or 'all 0', '| error:', (d.get('error') or {}).get('code'))
print('   message:', (d.get('error') or {}).get('message'))"; }
for args in "remove ms" "remove pkg:npm/ms" "remove ms --preserve-state" "remove ms --dry-run" "rollback ms"; do
  mk; echo "\$ $args --offline --json"; "$BIN" $args --offline --json | env; state
done
mk; echo "\$ remove ms --offline"; "$BIN" remove ms --offline 2>&1 | grep -v -E '^  - |^$' | sed 's/^/   /'; state
echo "\$ apply --check --offline"; "$BIN" apply --check --offline 2>&1 | head -3 | sed 's/^/   /'
