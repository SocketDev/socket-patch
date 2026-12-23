#!/bin/bash
# poetryrow.sh <work-dir> <cli> <port> <mode> [layout]: uvrow.sh's two layouts on Poetry (`uvx poetry`), each
# project with its own poetry.lock: `example` (examples/basic takes the root as { path = "../..", develop =
# true }) or `lib` (the root takes libs/lib). six==1.16.0 is declared by the project that is taken and patched
# by pypi/pyapi.py on <port>. Prints `poetry check --lock` and `poetry sync` (an in-project .venv, a cold
# cache) in each directory before and after the scan and after the undo, and the six.py each .venv imports.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; LAYOUT=${5:-example}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=1 POETRY_CACHE_DIR=$W/pcache-$MODE-$LAYOUT
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/poetry-$MODE-$LAYOUT; rm -rf $P $POETRY_CACHE_DIR; mkdir -p $P; cd $P
printf '.venv\n' > .gitignore
head() { printf '[tool.poetry]\nname = "%s"\nversion = "0.1.0"\ndescription = ""\nauthors = ["a <a@b.c>"]\n' "$1"; }
lib() { mkdir -p $1/src/mono; { head mono; printf 'packages = [{ include = "mono", from = "src" }]\n\n[tool.poetry.dependencies]\npython = ">=3.12"\nsix = "1.16.0"\n\n[build-system]\nrequires = ["poetry-core"]\nbuild-backend = "poetry.core.masonry.api"\n'; } > $1/pyproject.toml; printf 'import six\n' > $1/src/mono/__init__.py; }
app() { mkdir -p $1; { head basic; printf 'package-mode = false\n\n[tool.poetry.dependencies]\npython = ">=3.12"\nmono = { path = "%s", develop = true }\n' "$2"; } > $1/pyproject.toml; }
case $LAYOUT in
  example) lib .; app examples/basic ../..; DIRS=". examples/basic";;
  lib) app . libs/lib; lib libs/lib; DIRS=". libs/lib";;
esac
for d in $DIRS; do (cd $d && uvx -q poetry lock -q 2>&1 | tail -2); done
inst() { (cd $1 && rm -rf .venv; uvx -q poetry check --lock > $W/chk.log 2>&1; c=$?; uvx -q poetry sync -q > $W/inst.log 2>&1; echo "  in $1: poetry check --lock exit $c, poetry sync exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)] $(grep -m1 -i 'error\|not consistent\|changed significantly' $W/chk.log $W/inst.log | cut -c1-200)"); }
for d in $DIRS; do inst $d; done
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-${WIDTH:-300}; }
echo "== poetry $MODE $LAYOUT: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out | grep -v 'Next steps\|  [12]\. \|Saved about\|still differ'
echo "  git status: $(git status --short | tr '\n' ';')"
rm -rf $POETRY_CACHE_DIR; for d in $DIRS; do inst $d; done
echo "== poetry $MODE $LAYOUT: rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out | grep -i 'error\|restored\|reverted\|kept' | cut -c1-200
echo "  git status: $(git status --short | tr '\n' ';')"
rm -rf $POETRY_CACHE_DIR; for d in $DIRS; do inst $d; done
