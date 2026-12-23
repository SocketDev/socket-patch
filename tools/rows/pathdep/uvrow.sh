#!/bin/bash
# uvrow.sh <work-dir> <cli> <port> <mode> [layout]: two uv projects, each with its own uv.lock, one taking the
# other by path ([tool.uv.sources] <name> = { path = "…", editable = true }); six==1.16.0 is declared by the
# one that is taken, and patched by pypi/pyapi.py on <port>. The uv twin of #3059's cargo-fuzz layout.
# <layout> is `example` (default: the library is the root, examples/basic takes it as ../..), `lib` (the app
# is the root and takes libs/lib, which keeps a lock of its own) or `apart` (the control: examples/basic
# declares six itself and takes nothing by path). <mode> is vendored or hosted. Prints `uv sync --locked`
# with a cold cache in each directory before and after the scan, the last line of the six.py each .venv
# imports, `uv lock --check`, what `uv lock` then changes, the undo and the installs again.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; LAYOUT=${5:-example}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache-$MODE-$LAYOUT
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/uv-$MODE-$LAYOUT; rm -rf $P $UV_CACHE_DIR; mkdir -p $P; cd $P
printf '.venv\n*.egg-info\n' > .gitignore
lib() { mkdir -p $1/src/mono; printf '[project]\nname = "mono"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n' > $1/pyproject.toml; printf 'import six\n' > $1/src/mono/__init__.py; }
app() { mkdir -p $1; printf '[project]\nname = "basic"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["%s"]\n' "${3:-mono}" > $1/pyproject.toml; [ -n "$2" ] && printf '\n[tool.uv.sources]\nmono = { path = "%s", editable = true }\n' "$2" >> $1/pyproject.toml; }
case $LAYOUT in
  example) lib .; app examples/basic ../..; TAKER=examples/basic; DIRS=". examples/basic";;
  lib) app . libs/lib; lib libs/lib; TAKER=.; DIRS=". libs/lib";;
  apart) lib .; app examples/basic "" six==1.16.0; TAKER=examples/basic; DIRS=". examples/basic";;
esac
for d in $DIRS; do (cd $d && uv lock -q); done
inst() { (cd $1 && rm -rf .venv; uv sync -q --locked > $W/inst.log 2>&1; echo "  uv sync --locked in $1: exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)] $(grep -m1 -i 'error' $W/inst.log | cut -c1-200)"); }
for d in $DIRS; do inst $d; done
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$' | sed 's/^/  | /' | cut -c1-${WIDTH:-300}; }
echo "== uv $MODE $LAYOUT: scan"; $SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  exit $?"; show $W/scan.out | grep -v 'Next steps\|  [12]\. \|Saved about'
echo "  git status: $(git status --short | tr '\n' ';')"
rm -rf $UV_CACHE_DIR; for d in $DIRS; do inst $d; done
[ "$MODE" = vendored ] && { $SP vendor --check $API > $W/check.out 2>&1; echo "  vendor --check: exit $?"; show $W/check.out | head -4; }
(cd $TAKER && uv lock --check > $W/lc.log 2>&1; echo "  uv lock --check in $TAKER: exit $?"; cp uv.lock $W/scanned.lock; uv lock -q 2>/dev/null; diff $W/scanned.lock uv.lock | grep '^[<>]' | cut -c1-230 | sed 's/^</  the scan wrote:/; s/^>/  uv lock writes:/'; cp $W/scanned.lock uv.lock)
echo "== uv $MODE $LAYOUT: rollback"; $SP rollback --yes $API > $W/rb.out 2>&1; echo "  exit $?"; show $W/rb.out | grep -i 'error\|restored\|reverted\|kept' | cut -c1-200
echo "  git status: $(git status --short | tr '\n' ';')"
rm -rf $UV_CACHE_DIR; for d in $DIRS; do inst $d; done
