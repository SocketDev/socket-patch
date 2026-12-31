#!/bin/bash
# usage: add.sh <work dir> <socket-patch binary> <tools/rows> <poetry version> <vendored|hosted>   env: PORT (19460), SRC (PyPI-declared), CMD
# The same project as rows.sh, scanned, then one ordinary command of the developer in the project itself:
# CMD (default `add idna==3.7`; also `lock`, `remove`/`update` forms).  Prints where the lock takes six
# from before and after, which copy the environment holds, and what `vex` and `vendor --check` say.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; TOOLS=$3; PV=$4; MODE=$5; PORT=${PORT:-19460}; SRC=${SRC:-PyPI-declared}; CMD=${CMD:-add idna==3.7}
WHEEL=six-1.16.0-py2.py3-none-any.whl
POETRY="uvx -q --python 3.12 poetry==$PV"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=true POETRY_NO_INTERACTION=1 PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
cd "$W"; [ -f $WHEEL ] || curl -sSfO https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/$WHEEL
d=$W/add-$PV-$MODE-$SRC; rm -rf $d; mkdir -p $d; cd $d
{ printf '[tool.poetry]\nname = "demo"\nversion = "0.1.0"\ndescription = ""\nauthors = []\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = "^3.12"\n%s\n' "$( [ "$SRC" = none ] && echo 'six = "1.16.0"' || echo "six = {version = \"1.16.0\", source = \"${SRC%-declared}\"}" )"
  case "$SRC" in *-declared) printf '\n[[tool.poetry.source]]\nname = "%s"\npriority = "primary"\n' "${SRC%-declared}";; esac; } > pyproject.toml
$POETRY lock > $d.lock.log 2>&1; $POETRY install --no-root > $d.install.log 2>&1
$POETRY check --lock > $d.check0.log 2>&1; c0=$?
python3 $TOOLS/pypi/pyapi.py $PORT $d.api.log $W/$WHEEL six 1.16.0 six.py > $d.api.out 2>&1 & AP=$!
for n in $(seq 60); do [ -s $d.api.out ] && break; sleep 0.25; done; sleep 1
src() { grep -A12 '^name = "six"' poetry.lock | grep -A2 'package.source' | grep -o 'type = "[a-z]*"' | sed 's/type = "file"/the vendored wheel/; s/type = "url"/the patch URL/' | grep . || echo 'the registry'; }
copy() { tail -1 .venv/lib/python*/site-packages/six.py | grep -q socket-patched && echo patched || echo unpatched; }
vexsay() { if [ $MODE = hosted ]; then $BIN vex $API --output $d.vex.json > $d.vex.out 2>&1; else $BIN vex --offline --output $d.vex.json > $d.vex.out 2>&1; fi; local rc=$?; echo "exit $rc$( [ $rc = 0 ] && python3 -c "import json;d=json.load(open('$d.vex.json'));print(',', len(d.get('statements',[])), 'statement(s)')" )"; rm -f $d.vex.json; }
echo "== Poetry $PV, $MODE, source: $SRC (poetry check --lock before the scan: exit $c0)"
$BIN scan --mode $MODE --yes $API > $d.scan.out 2> $d.scan.err; echo "  scan --mode $MODE: exit $?"
grep -i "source" $d.scan.out $d.scan.err | sed 's/^[^:]*://' | cut -c1-400 | sed 's/^/    | /'
[ $MODE = hosted ] && { rm -rf .venv; $POETRY install --no-root > $d.install2.log 2>&1; }
[ $MODE = vendored ] && { $POETRY install --no-root > $d.install2.log 2>&1; }
echo "  after the scan and \`poetry install\`:   the lock takes six from $(src); installed: $(copy); vex: $(vexsay)$( [ $MODE = vendored ] && { $BIN vendor --check > /dev/null 2>&1; echo "; vendor --check: exit $?"; })"
$POETRY $CMD > $d.cmd.log 2>&1; rc=$?
echo "  after \`poetry $CMD\` (exit $rc):   the lock takes six from $(src); installed: $(copy); vex: $(vexsay)$( [ $MODE = vendored ] && { $BIN vendor --check > /dev/null 2>&1; echo "; vendor --check: exit $?"; })"
kill $AP 2>/dev/null; wait $AP 2>/dev/null; exit 0
