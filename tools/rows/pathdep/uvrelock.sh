#!/bin/bash
# uvrelock.sh <work-dir> <cli> <port> <mode> [layout]: uvrow.sh's tree (run that row first; this script
# resets the tree to its first commit), then the scan, the `uv lock` uv asks for in the project that takes
# the other by path, a commit, and the undo: its exit status, `uv lock --check` and `uv sync --locked` in
# each directory, and what is left in the taker's lock.
set -u
W=$(cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; LAYOUT=${5:-example}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache-$MODE-$LAYOUT
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
case $LAYOUT in example) TAKER=examples/basic; DIRS=". examples/basic";; lib) TAKER=.; DIRS=". libs/lib";; esac
cd $W/uv-$MODE-$LAYOUT && git reset -q --hard $(git rev-list --max-parents=0 HEAD) && git clean -qfdx
inst() { (cd $1 && rm -rf .venv; uv lock --check > /dev/null 2>&1; c=$?; uv sync -q --locked > $W/inst.log 2>&1; echo "  in $1: uv lock --check exit $c, uv sync --locked exit $? [$(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)]"); }
$SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "== uv $MODE $LAYOUT: scan exit $?"
(cd $TAKER && uv lock -q 2>/dev/null; echo "  uv lock in $TAKER: exit $?"); for d in $DIRS; do inst $d; done
git add -A && git -c user.email=a@b -c user.name=a commit -qm patched
for n in first second; do
  $SP rollback --yes $API > $W/rb.out 2>&1; echo "== rollback, $n run: exit $?"
  grep -v 'api-token\|Got: tok' $W/rb.out | grep -i 'error\|restored\|reverted\|kept\|left\|drift' | cut -c1-${WIDTH:-260} | sed 's/^/  | /'
  for d in $DIRS; do inst $d; done
  echo "  left in $TAKER/uv.lock: $(grep -n 'socket\|127.0.0.1' $TAKER/uv.lock | cut -c1-150 | tr '\n' ';')"
  echo "  git status against the first commit: $(git diff --stat $(git rev-list --max-parents=0 HEAD) | tail -1)"
done
