#!/bin/bash
# pyrow.sh <work-dir> <cli> <port> <tool> <mode>: a Python project whose manifest and lock a second directory
# reaches through links, against pypi/pyapi.py serving six 1.16.0 on <port>. <tool> is uv (pyproject.toml and
# uv.lock linked) or pip (requirements.txt linked); <mode> vendored or hosted. Each directory has its own .venv.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; TOOL=$4; MODE=$5
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache-$TOOL-$MODE
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/$TOOL-$MODE; rm -rf $P $UV_CACHE_DIR; mkdir -p $P/services/api; cd $P
printf '.venv\n' > .gitignore
if [ $TOOL = uv ]; then
  printf '[project]\nname = "mono"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' > pyproject.toml
  uv lock -q; ln -s ../../pyproject.toml services/api/pyproject.toml; ln -s ../../uv.lock services/api/uv.lock
  inst() { (cd $1 && rm -rf .venv $UV_CACHE_DIR; uv sync -q --locked > $W/inst.log 2>&1; echo "  uv sync --locked in $1: exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)] $(grep -m1 -i 'error' $W/inst.log | cut -c1-260)"); }
else
  printf 'six==1.16.0\n' > requirements.txt; ln -s ../../requirements.txt services/api/requirements.txt
  inst() { (cd $1 && rm -rf .venv $UV_CACHE_DIR; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt > $W/inst.log 2>&1; echo "  pip install -r requirements.txt in $1: exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)] $(grep -m1 -i 'error' $W/inst.log | cut -c1-260)"); }
fi
inst .; inst services/api
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-360; }
echo "== $TOOL $MODE: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')"
git diff | grep '^[+-]' | grep -v '^+++\|^---' | cut -c1-200 | head -12 | sed 's/^/  d /'
inst .; inst services/api
[ "$MODE" = vendored ] && { $SP vendor --check $API > $W/check.out 2>&1; echo "  vendor --check: exit $?"; show $W/check.out | head -6; }
$SP vex $API > $W/vex.json 2> $W/vex.err; echo "  vex: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$W/vex.json')); print([s.get('status') for s in v.get('statements',[])])
except Exception as x: print('no doc')") $(grep -v 'api-token\|Got: tok' $W/vex.err | head -3 | cut -c1-240 | tr '\n' ' ')"
echo "== $TOOL $MODE: rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out
echo "  git status: $(git status --short | tr '\n' ';')"
inst .; inst services/api
