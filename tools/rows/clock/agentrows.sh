#!/bin/bash
# usage: agentrows.sh <socket-patch binary> <work dir> <tools/rows dir>
# One real npm project (ms@2.1.3, left-pad@1.3.0) and one Python venv (six 1.16.0, imported once so a .pyc exists),
# each with an offline agent record (../stage.py), through apply, apply again, vex, list, rollback and rollback again
# under the machine's clock and under four wrong ones (see clock.py). Prints one line per step and clock: the exit
# code, the JSON status and summary, and a digest of the patched files; a line that differs from `ctl` is marked.
BIN=$1; W=$2; T=$3; export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_UPDATE_STATE_DIR=$W/upd
rm -rf $W/seed; mkdir -p $W/seed/js $W/seed/py; cd $W/seed/js
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3","left-pad":"1.3.0"}}' > package.json
npm install --no-audit --no-fund > $W/npm.log 2>&1 || { echo "npm install failed"; exit 1; }
python3 $T/stage.py . a1000000-1111-4111-8111-000000000001=pkg:npm/ms@2.1.3=package/index.js=$PWD/node_modules/ms/index.js='\n/* socket-patched */\n' \
  a1000000-1111-4111-8111-000000000002=pkg:npm/left-pad@1.3.0=package/index.js=$PWD/node_modules/left-pad/index.js='\n/* socket-patched */\n' > /dev/null
cd $W/seed/py; python3 -m venv .venv > $W/venv.log 2>&1 && .venv/bin/pip install -q six==1.16.0 >> $W/venv.log 2>&1 || { echo "venv failed"; exit 1; }
.venv/bin/python -c 'import six' ; SIX=$(.venv/bin/python -c 'import six; print(six.__file__)')
python3 $T/stage.py . a1000000-1111-4111-8111-000000000003=pkg:pypi/six@1.16.0=six.py=$SIX='\nSOCKET_PATCHED = 1\n' > /dev/null
shape() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, len(e.get('statements') or []) or '')"; }
declare -A FT=( [ctl]="" [past]="faketime -f -10y" [future]="faketime -f +10y" [y2040]="faketime -f +14y" [epoch]="faketime -f -58y" )
for proj in js py; do echo "== $proj"; declare -A REF=()
  for k in ctl past future y2040 epoch; do rm -rf $W/$k-$proj; cp -a $W/seed/$proj $W/$k-$proj; done
  for step in "apply --offline --json" "apply --offline --json" "vex --offline --output vex.json" "list --json" "rollback --offline --json --yes" "rollback --offline --json --yes"; do
    for k in ctl past future y2040 epoch; do cd $W/$k-$proj
      if [ $k = ctl ]; then $BIN $step > $W/o.json 2> $W/o.err; rc=$?; else NO_FAKE_STAT=1 DONT_FAKE_MONOTONIC=1 ${FT[$k]} $BIN $step > $W/o.json 2> $W/o.err; rc=$?; fi
      case "$step" in vex*) cp vex.json $W/o.json 2>/dev/null; ts=" timestamp $(python3 -c "import json;print(json.load(open('vex.json')).get('timestamp'))" 2>/dev/null)";; *) ts="";; esac
      files=$(cat node_modules/ms/index.js node_modules/left-pad/index.js .venv/lib/python*/site-packages/six.py 2>/dev/null | sha256sum | cut -c1-12)
      pyc=$(ls .venv/lib/python*/site-packages/__pycache__/six.*.pyc 2>/dev/null | wc -l); [ $proj = py ] && run=" pyc:$pyc import:$(.venv/bin/python -c 'import six; print(getattr(six,"SOCKET_PATCHED",0))' 2>&1 | tail -1)" || run=""
      line="exit $rc $(shape $W/o.json) files $files$run"; [ $k = ctl ] && REF[$step]="$line"
      [ "$line" = "${REF[$step]}" ] && mark="" || mark="   <== DIFFERS from ctl"
      printf '  %-34s %-7s %s%s%s\n' "$step" $k "$line" "$ts" "$mark"; grep -m1 -i 'panicked\|overflow' $W/o.err | cut -c1-200
    done; done; done
