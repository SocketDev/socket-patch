#!/bin/bash
# below.sh <work-dir> <cli> <port> <tool> <undo>: two independent Python projects, one in the root and one in
# tools/x, both on six==1.16.0 (patched by pypi/pyapi.py on <port>). A vendored scan from the root, then the
# undo from the root, its exit status, what it left, `vendor --check`, and the undo a second time.
# <tool> is uv (pyproject.toml and uv.lock) or pip (requirements.txt); <undo> is rollback, revert (`vendor
# --revert`) or remove (`remove pkg:pypi/six@1.16.0`).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; TOOL=$4; UNDO=$5
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/$TOOL-$UNDO; rm -rf $P; mkdir -p $P/tools/x; cd $P; printf '.venv\n' > .gitignore
if [ $TOOL = uv ]; then
  for d in . tools/x; do printf '[project]\nname = "p%s"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' "$(basename $(cd $d && pwd))" > $d/pyproject.toml; (cd $d && uv lock -q); done
else
  for d in . tools/x; do printf 'six==1.16.0\n' > $d/requirements.txt; done
fi
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-330; }
$SP scan --mode vendored --yes $API > $W/scan.out 2>&1; echo "== $TOOL: vendored scan: exit $?; git status: $(git status --short | tr '\n' ';')"
git add -A && git -c user.email=a@b -c user.name=a commit -qm vendored
undo() { case $UNDO in rollback) $SP rollback --yes $API;; revert) $SP vendor --revert --yes $API;; remove) $SP remove pkg:pypi/six@1.16.0 --yes $API;; esac; }
for n in first second; do
  undo > $W/undo.out 2>&1; echo "== $TOOL: $UNDO from the root, $n run: exit $?"; show $W/undo.out
  echo "  git status: $(git status --short | tr '\n' ';')"
  $SP vendor --check $API > $W/check.out 2>&1; echo "  vendor --check: exit $?"; show $W/check.out | head -4
done
