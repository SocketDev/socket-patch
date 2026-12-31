#!/bin/bash
# usage: agent.sh <socket-patch binary> <work dir> <vlt.js>
#   env: DEPS ('{"ms":"2.1.3"}'), LINE (the line prepended to index.js; default requires ms), VLT_JSON
# Agent mode, the twin of rows.sh and hosted.sh: a vlt project on is-odd@3.0.1, an offline record staged by
# ../depmanifest/stage_dep.py that rewrites the installed package's own package.json, `apply --offline`, then what
# vlt does with the patched copy: `vlt install` and `vlt ci` (each in a copy of the applied project), whether the
# package loads and is still patched, `vex --offline`, `rollback --offline` and the install after it.
BIN=$1; W=$2; VLT="node $3"; DEPS=${DEPS:-'{"ms":"2.1.3"}'}; LINE=${LINE:-"/* socket-patched */ require('ms');"}
HERE=$(cd "$(dirname "$0")" && pwd); REG="--registry=https://registry.npmjs.org/"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg
state() { echo "    require('is-odd'): $(node -e "require('is-odd'); console.log('loads')" 2>&1 | grep -m1 -E 'loads|Cannot find module|Error' | cut -c1-60); patched: $(grep -c socket-patched node_modules/is-odd/index.js 2>/dev/null); installed copy declares: $(node -p "JSON.stringify(require('is-odd/package.json').dependencies||{})" 2>/dev/null); lock: $(cmp -s vlt-lock.json $W/lock.orig && echo unchanged || echo CHANGED)"; }
shape() { python3 -c "
import json
try: e=json.load(open('$1'))
except Exception: print('not json'); raise SystemExit
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}))"; }
rm -rf $W/proj $W/copy-*; mkdir -p $W/proj; cd $W/proj
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1"}}' > package.json
[ -n "$VLT_JSON" ] && printf '%s\n' "$VLT_JSON" > vlt.json
echo "== vlt $($VLT --version), agent, the patch sets dependencies $DEPS"; $VLT install $REG > $W/i0.log 2>&1; echo " install: exit $?"; cp vlt-lock.json $W/lock.orig; state
python3 $HERE/../depmanifest/stage_dep.py . "$(readlink -f node_modules/is-odd)" pkg:npm/is-odd@3.0.1 "$DEPS" "$LINE" > /dev/null
$BIN apply --offline --json > $W/apply.json 2> $W/apply.err; echo " apply --offline: exit $? $(shape $W/apply.json)"; state
$BIN vex --offline --output $W/vex.json > $W/vex.out 2>&1; echo " vex --offline: exit $? $(python3 -c "import json;print(len(json.load(open('$W/vex.json')).get('statements',[])),'statement(s)')" 2>/dev/null) $(grep -m1 -o 'dependency_not_installed\|package_not_found' $W/vex.out)"
for how in install ci; do rm -rf $W/copy-$how; cp -a $W/proj $W/copy-$how; echo " a copy of the applied project, vlt $how:"
  (cd $W/copy-$how && $VLT $how $REG > $W/$how.log 2>&1; echo "    exit $? $(grep -m1 -i 'missing from\|out of sync\|error' $W/$how.log | cut -c1-150)"; state
   $BIN apply --offline --json > $W/apply2-$how.json 2> /dev/null; echo "    apply --offline again: exit $? $(shape $W/apply2-$how.json)"); done
$BIN rollback --offline --yes --json > $W/rb.json 2> $W/rb.err; echo " rollback --offline: exit $? $(shape $W/rb.json)"; state
$VLT install $REG > $W/i2.log 2>&1; echo " vlt install after the undo: exit $?"; state
