#!/bin/bash
# peers.sh <fixture> <name>: a workspace whose two members resolve use-sync-external-store@1.2.0 under two
# React versions (two store entries of one release), with agent records staged for it, left-pad and ms.
# Runs apply (dry, wet, again, --check), list, vex, rollback (dry, wet) and prints each envelope's events.
# R: work directory; T: tools/rows; BIN: the CLI.
fx=$1; name=$2; p=$R/w/$name; rm -rf $p; cp -a $fx $p; cd $p
python3 $T/stage.py $p \
 "b0000000-2222-4222-8222-000000000000=pkg:npm/use-sync-external-store@1.2.0=package/index.js=$p/a/node_modules/use-sync-external-store/index.js=\\n/* row patch */\\n" \
 "b0000001-2222-4222-8222-000000000001=pkg:npm/left-pad@1.3.0=package/index.js=$p/a/node_modules/left-pad/index.js=\\n/* row patch */\\n" \
 "b0000002-2222-4222-8222-000000000002=pkg:npm/ms@2.1.3=package/index.js=$p/b/node_modules/ms/index.js=\\n/* row patch */\\n" > /dev/null
show() { python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception as e: print('$1: not json'); sys.exit()
print('$1:', d['status'], {k:v for k,v in d['summary'].items() if v and k!='bytesFreed'})
for e in d['events']:
    if 'use-sync' in (e.get('purl') or '') and not (e.get('details') or {}).get('manifest'): print('     ', e['action'], e.get('errorCode') or '', [f.get('path')[-58:] for f in e.get('files',[])])"; }
"$BIN" apply --offline --dry-run --json 2>/dev/null | show "apply --dry-run"
"$BIN" apply --offline --json 2>/dev/null | show "apply"
echo "   store copies patched: $(grep -l 'row patch' node_modules/.*/use-sync-external-store@*/node_modules/use-sync-external-store/index.js 2>/dev/null | wc -l) of $(ls -d node_modules/.*/use-sync-external-store@* | wc -l)"
"$BIN" apply --offline --json 2>/dev/null | show "apply again"
"$BIN" apply --check --offline --json 2>/dev/null | show "apply --check"
"$BIN" rollback --offline --dry-run --json 2>/dev/null | show "rollback --dry-run"
"$BIN" rollback --offline --json 2>/dev/null | show "rollback"
echo "   store copies still patched: $(grep -l 'row patch' node_modules/.*/*/node_modules/*/index.js 2>/dev/null | wc -l)"
