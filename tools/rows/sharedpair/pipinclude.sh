#!/bin/bash
# pipinclude.sh <work-dir> <cli> <port> <mode>: a root requirements.txt (six==1.16.0) and a second directory
# whose requirements.txt includes it (`-r ../../requirements.txt`), against pypi/pyapi.py on <port>. Installs
# with real pip (python -m pip) and with uv pip, from the root and from the second directory.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache-incl-$MODE PIP_DISABLE_PIP_VERSION_CHECK=1
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/incl-$MODE; rm -rf $P $UV_CACHE_DIR; mkdir -p $P/services/api; cd $P
printf '.venv\n' > .gitignore; printf 'six==1.16.0\n' > requirements.txt; printf -- '-r ../../requirements.txt\n' > services/api/requirements.txt
inst() { (cd $1 && rm -rf .venv; uv venv -q --seed .venv 2>/dev/null; .venv/bin/python -m pip install -q --no-cache-dir -r requirements.txt > $W/inst.log 2>&1; echo "  pip install -r requirements.txt in $1: exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-30)] $(grep -m1 -i 'error' $W/inst.log | cut -c1-230)"
  rm -rf .venv $UV_CACHE_DIR; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt > $W/inst.log 2>&1; echo "  uv pip install -r requirements.txt in $1: exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-30)] $(grep -m1 -i 'error' $W/inst.log | cut -c1-230)"); }
echo "before the scan"; inst .; inst services/api
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$\|Saved about\|Next steps\|^  [12]\.' | sed 's/^/  | /' | cut -c1-420; }
echo "== $MODE scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')"; git diff | grep '^[+-]' | grep -v '^+++\|^---' | cut -c1-200 | sed 's/^/  d /'
inst .; inst services/api
echo "== rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out | cut -c1-200; echo "  git status: $(git status --short | tr '\n' ';')"
