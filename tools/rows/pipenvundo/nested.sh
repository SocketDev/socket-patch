#!/bin/bash
# usage: nested.sh <label>
# A Pipenv project below the root of a checkout (services/app, six under
# [dev-packages]), beside a root Pipfile.lock that does not hold six. A bare
# hosted scan from the root, an install of the pin, then a bare `rollback`
# from the root: plain, --dry-run, --silent, and --json (which takes one
# project directory). The undo's reinstall advisory must follow the lock
# of the directory it undid, not the root's.
S=${ROWS_HOME:?}; label=$1; PORT=${PORT:-8473}; PIPENV=${PIPENV:-pipenv}
w=$S/py/nested-$label; rm -rf $w; mkdir -p $w/repo/services/app; cd $w/repo; git init -q .
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 PIPENV_VENV_IN_PROJECT=1 PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_NOSPIN=1 PIPENV_YES=1
export PIPENV_CACHE_DIR=$w/pipenvcache PIP_CACHE_DIR=$w/pipcache NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost; unset VIRTUAL_ENV
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
src='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n'
printf "$src"'[packages]\nidna = "==3.7"\n\n[dev-packages]\nsix = "==1.16.0"\npackaging = "==24.0"\n\n[requires]\npython_version = "3.12"\n' > services/app/Pipfile
printf "$src"'[packages]\nidna = "==3.7"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
(cd services/app && $PIPENV lock > $w/lock1.log 2>&1 && $PIPENV sync --dev > $w/sync1.log 2>&1); $PIPENV lock > $w/lock0.log 2>&1
printf '.venv/\n' > .gitignore; git add -A > /dev/null 2>&1; git -c user.name=t -c user.email=t@example.invalid commit -qm init
cp services/app/Pipfile.lock $w/app.lock.orig; cp Pipfile.lock $w/root.lock.orig
six() { (cd services/app && .venv/bin/python -c 'import six;print("  six:", "PATCHED" if "socket-patched" in open(six.__file__).read() else "upstream")'); }
scan() { $SP scan --mode hosted --yes $API > $w/scan.out 2> $w/scan.err; echo "== bare hosted scan from the root: exit $? [$(git status --short | tr '\n' ' ')]"; }
scan; grep -E '^==|Switched' $w/scan.out
(cd services/app && rm -rf .venv && $PIPENV sync --dev > $w/sync2.log 2>&1); six
for flags in "" "--dry-run" "--silent" "--json" "--json --dry-run"; do
  [ -n "$(git status --short)" ] || scan
  $SP rollback --yes $flags $API > $w/undo.out 2> $w/undo.err; echo "== bare rollback $flags: exit $?"
  echo "-- stdout"; cut -c1-700 $w/undo.out; echo "-- stderr"; cut -c1-700 $w/undo.err
  echo "after: [$(git status --short | tr '\n' ' ')]"
done
$SP rollback --yes $API > /dev/null 2>&1
cmp -s services/app/Pipfile.lock $w/app.lock.orig && echo "app lock: byte for byte"; cmp -s Pipfile.lock $w/root.lock.orig && echo "root lock: byte for byte"
