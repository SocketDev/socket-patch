#!/bin/bash
# usage: rows.sh <work dir> <socket-patch binary> <tools/rows> <poetry version> <vendored|hosted>   env: PORT (19400), SRC (pypi)
# A package pinned to a source in pyproject.toml, locked and installed by the given Poetry, then scanned.
# SRC=pypi: `six = {version = "1.16.0", source = "pypi"}`, the implicit source by name (the lock records no
# [package.source]); SRC=pypi-declared: the same with
# `[[tool.poetry.source]] name = "pypi"` declared; SRC=none: no source key (the control); SRC=internal: an explicit source of that name on PyPI's index (the lock records one).  The scan's text says Poetry 1.3 - 2.2 refuse the
# rewired lock and 2.3+ install it.  Each row: the scan, `poetry install` of the scan's commit in a fresh
# clone, `poetry check --lock`, a `poetry lock` over it, `vex`, the undo against the pre-scan lock.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; TOOLS=$3; PV=$4; MODE=$5; PORT=${PORT:-19400}; SRC=${SRC:-pypi}
WHEEL=six-1.16.0-py2.py3-none-any.whl
POETRY="uvx -q --python 3.12 poetry==$PV"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=true POETRY_NO_INTERACTION=1 PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
cd "$W"; [ -f $WHEEL ] || curl -sSfO https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/$WHEEL
d=$W/$PV-$MODE-$SRC; rm -rf $d $d-clone; mkdir -p $d; cd $d
{ printf '[tool.poetry]\nname = "demo"\nversion = "0.1.0"\ndescription = ""\nauthors = []\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = "^3.12"\n%s\n' "$( [ "$SRC" = none ] && echo 'six = "1.16.0"' || echo "six = {version = \"1.16.0\", source = \"${SRC%-declared}\"}" )"
  case "$SRC" in *-declared) printf '\n[[tool.poetry.source]]\nname = "%s"\npriority = "primary"\n' "${SRC%-declared}";; esac
  case "$SRC" in pypi|PyPI|*-declared|none) ;; *) printf '\n[[tool.poetry.source]]\nname = "%s"\nurl = "https://pypi.org/simple/"\npriority = "explicit"\n' "$SRC";; esac; } > pyproject.toml
$POETRY lock > $d.lock.log 2>&1; l=$?; $POETRY install --no-root > $d.install.log 2>&1; i=$?
$POETRY check --lock > $d.check0.log 2>&1; c0=$?
git init -q .; printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base; git tag base
python3 $TOOLS/pypi/pyapi.py $PORT $d.api.log $W/$WHEEL six 1.16.0 six.py > $d.api.out 2>&1 & AP=$!
for n in $(seq 60); do [ -s $d.api.out ] && break; sleep 0.25; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])" $1; }
echo "== Poetry $PV, $MODE, source = \"$SRC\": lock exit $l (lock-version $(grep -m1 '^lock-version' poetry.lock | cut -d'"' -f2), $(head -1 poetry.lock | cut -c1-70)), install exit $i, check --lock exit $c0"
$BIN scan --mode $MODE --yes --json $API > $d.scan.json 2> $d.scan.err; echo "  scan: exit $? $(summ $d.scan.json)"
python3 -c "
import json,sys
e=json.load(open(sys.argv[1]))
for w in (e.get('warnings') or []):
    if 'source' in (w.get('detail') or ''): print('    ', w.get('code'), '|', w.get('detail')[:330])
for ev in e.get('events',[]):
    if 'source' in (ev.get('reason') or '') or 'source' in (ev.get('error') or ''): print('    ', ev.get('action'), ev.get('errorCode'), '|', (ev.get('reason') or ev.get('error'))[:330])" $d.scan.json
echo "  files the scan changed: $(git status --short | tr '\n' ' ')"
echo "  poetry.lock changed: $(git diff --quiet -- poetry.lock && echo no || echo yes); six's source in the lock: $(grep -A12 '^name = "six"' poetry.lock | grep -A4 'package.source' | tr '\n' ' ' | cut -c1-170)"
$G add -A; $G commit -qm scanned -q --allow-empty
git clone -q $d $d-clone
( cd $d-clone; $POETRY install --no-root > $d.fresh.log 2>&1; echo "  a fresh clone, poetry install: exit $?; six: $(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | grep -q socket-patched && echo patched || echo 'unpatched or absent'); $(grep -m1 -i 'error\|not satisf\|Unable\|refus' $d.fresh.log | cut -c1-200)"
  $POETRY check --lock > $d.check.log 2>&1; echo "    poetry check --lock: exit $? $(grep -m1 -i 'error\|changed\|not' $d.check.log | cut -c1-160)"
  if [ $MODE = hosted ]; then $BIN vex $API --output vex.json > $d.vex.out 2>&1; else $BIN vex --offline --output vex.json > $d.vex.out 2>&1; fi; echo "    vex: exit $?; $(python3 -c "import json;d=json.load(open('vex.json'));print(len(d.get('statements',[])),'statement(s)')" 2>/dev/null || echo 'no document')"
  cp poetry.lock $d.before-relock; $POETRY lock > $d.relock.log 2>&1; rl=$?; $BIN vendor --check --json > $d.vcheck2.json 2>/dev/null; vc2=$?; echo "    poetry lock over it: exit $rl; vendor --check after it: exit $vc2; the lock $(cmp -s poetry.lock $d.before-relock && echo 'is unchanged' || echo "CHANGED: six's source now: $(grep -A12 '^name = "six"' poetry.lock | grep -A4 'package.source' | tr '\n' ' ' | cut -c1-150)")" )
if [ $MODE = vendored ]; then $BIN vendor --check --json $API > $d.vcheck.json 2>/dev/null; echo "  vendor --check: exit $?"; $BIN vendor --revert --yes --json $API > $d.undo.json 2> $d.undo.err; else $BIN rollback --yes --json $API > $d.undo.json 2> $d.undo.err; fi; echo "  undo: exit $? $(summ $d.undo.json)"
for f in pyproject.toml poetry.lock; do git diff --quiet base -- $f && echo "    $f: as before the scan" || echo "    $f: differs from before the scan"; done
kill $AP 2>/dev/null; wait $AP 2>/dev/null; exit 0
