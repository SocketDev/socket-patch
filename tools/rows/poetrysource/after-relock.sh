#!/bin/bash
# usage: after-relock.sh <work dir> <socket-patch binary> <tools/rows> <poetry version> <vendored|hosted> <port of the rows.sh run>   env: SRC
# After rows.sh: its clone holds the state a bare `poetry lock` leaves in a source-pinned project (the lock back
# on the registry release, the patched copy still installed).  What each command then says, each on a copy.
W=$(cd "$1" && pwd); BIN=$2; TOOLS=$3; PV=$4; MODE=$5; PORT=$6; SRC=${SRC:-pypi}
POETRY="uvx -q --python 3.12 poetry==$PV"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=true POETRY_NO_INTERACTION=1 PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
base=$W/$PV-$MODE-$SRC; c=$base-clone
python3 $TOOLS/pypi/pyapi.py $PORT $base.api2.log $W/six-1.16.0-py2.py3-none-any.whl six 1.16.0 six.py > $base.api2.out 2>&1 & AP=$!
for n in $(seq 60); do [ -s $base.api2.out ] && break; sleep 0.25; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])" $1; }
src() { grep -A12 '^name = "six"' $1/poetry.lock | grep -A2 'package.source' | grep -o 'type = "[a-z]*"' || echo 'the registry'; }
copy() { rm -rf $c-$1; cp -a $c $c-$1; cd $c-$1; }
echo "== Poetry $PV, $MODE, source = \"$SRC\", after a bare \`poetry lock\`: six's source in the lock: $(src $c)"
copy vex; if [ $MODE = hosted ]; then $BIN vex $API --output vex2.json > $base.vex2.out 2>&1; else $BIN vex --offline --output vex2.json > $base.vex2.out 2>&1; fi
echo "  vex (the patched copy still installed): exit $?; $(python3 -c "import json;d=json.load(open('vex2.json'));print([s.get('status') for s in d.get('statements',[])])" 2>/dev/null || echo 'no document'); $(grep -m1 -i 'error\|warn' $base.vex2.out | cut -c1-220)"
copy fresh; rm -rf .venv; $POETRY install --no-root > $base.fresh2.log 2>&1; echo "  poetry install, a new environment: exit $?; six: $(tail -1 .venv/lib/python*/site-packages/six.py | grep -q socket-patched && echo patched || echo unpatched)"
if [ $MODE = hosted ]; then $BIN vex $API --output vex3.json > $base.vex3.out 2>&1; else $BIN vex --offline --output vex3.json > $base.vex3.out 2>&1; fi
echo "    vex there: exit $?; $(python3 -c "import json;d=json.load(open('vex3.json'));print([s.get('status') for s in d.get('statements',[])])" 2>/dev/null || echo 'no document'); $(grep -m1 -i 'error\|warn' $base.vex3.out | cut -c1-220)"
copy rescan; $BIN scan --mode $MODE --yes --json $API > $base.rescan.json 2> $base.rescan.err; echo "  scan --mode $MODE again: exit $? $(summ $base.rescan.json); six's source: $(src .)"
[ $MODE = vendored ] && { $BIN vendor --check --json > $base.vcheck3.json 2>/dev/null; echo "    vendor --check after it: exit $?"; }
copy undo; if [ $MODE = vendored ]; then $BIN vendor --revert --yes --json $API > $base.undo2.json 2> $base.undo2.err; else $BIN rollback --yes --json $API > $base.undo2.json 2> $base.undo2.err; fi
echo "  the undo from that state: exit $? $(summ $base.undo2.json); poetry.lock $(git diff --quiet base -- poetry.lock && echo 'as before the first scan' || echo 'differs from before the first scan'); left: [$(git status --short | tr '\n' ' ')]"
kill $AP 2>/dev/null; wait $AP 2>/dev/null; exit 0
