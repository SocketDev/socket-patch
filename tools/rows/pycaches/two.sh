#!/bin/bash
# usage: two.sh <label> <uv|pip|poetry|pipenv> <hosted|vendored>    env: ROWS_HOME (holds sp-main), PORT (8473), PIPENV
# Two projects (A, B) on six==1.16.0 that share the tool's caches. B is never scanned. Every check is an
# install into a new environment, so only the lock and the cache decide which build lands.
S=${ROWS_HOME:?}; label=$1; tool=$2; mode=$3; PORT=${PORT:-8473}; PIPENV=${PIPENV:-pipenv}
w=$S/pycaches/$label-$tool-$mode; rm -rf $w; mkdir -p $w/A $w/B $w/home
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 HOME=$w/home UV_CACHE_DIR=$w/cache/uv PIP_CACHE_DIR=$w/cache/pip POETRY_CACHE_DIR=$w/cache/poetry \
  PIPENV_CACHE_DIR=$w/cache/pipenv POETRY_VIRTUALENVS_IN_PROJECT=true PIPENV_VENV_IN_PROJECT=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIPENV_YES=1 PIPENV_NOSPIN=1
unset VIRTUAL_ENV
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
NP="env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy -u HTTP_PROXY -u http_proxy"
mk() { cd $w/$1
  case $tool in
    uv)     printf '[project]\nname = "demo%s"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' $1 > pyproject.toml; uv lock -q --python 3.12;;
    pip)    printf 'six==1.16.0\n' > requirements.txt;;
    poetry) printf '[project]\nname = "demo%s"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[tool.poetry]\npackage-mode = false\n' $1 > pyproject.toml; uv venv -q .venv --python 3.12; poetry lock -q;;
    pipenv) printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > Pipfile; uv venv -q .venv --python 3.12; $PIPENV lock > $w/lock-$1.log 2>&1;;
  esac; }
inst() { # a new environment, then the tool's install from the lock
  rm -rf .venv
  case $tool in
    uv)     c="uv sync -q --python 3.12";;
    pip)    uv venv -q --seed .venv --python 3.12; c=".venv/bin/pip install -q -r requirements.txt";;
    poetry) uv venv -q .venv --python 3.12; c="poetry install -q --no-root";;
    pipenv) uv venv -q .venv --python 3.12; c="$PIPENV sync";;
  esac
  $c > $w/inst.log 2>&1; local rc=$?; if [ $rc -ne 0 ]; then $NP $c > $w/inst.log 2>&1; rc=$?; fi
  local f=.venv/lib/python3.12/site-packages/six.py b="NOT INSTALLED"
  [ -f $f ] && { grep -q socket-patched $f && b=PATCHED || b=upstream; }
  printf '    %-34s exit %s  six: %s %s\n' "$1" $rc "$b" "$([ $rc -ne 0 ] && grep -v '^$' $w/inst.log | tail -2 | tr '\n' ' ' | cut -c1-200)"; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded'], [wv.get('code') for wv in e.get('warnings',[])], e.get('error') or '')
"; }
echo "== $label: $tool $(case $tool in uv) uv --version;; pip) echo;; poetry) poetry --version;; pipenv) $PIPENV --version;; esac), $mode"
mk B; inst "B, before A is scanned"
mk A; inst "A, before the scan"
for f in uv.lock requirements.txt poetry.lock Pipfile.lock; do [ -f $f ] && cp $f $w/orig-$f; done
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  A: scan --mode $mode: exit $?"; summ $w/scan.json
inst "A, after the scan"
cd $w/B; inst "B, after A installed the patch"
case $tool in uv) uv sync -q --reinstall --python 3.12 > $w/b-re.log 2>&1;; pip) .venv/bin/pip install -q --force-reinstall -r requirements.txt > $w/b-re.log 2>&1;; *) true;; esac
[ $tool = uv -o $tool = pip ] && printf '    %-34s exit %s  six: %s\n' "B, a forced reinstall" $? "$(grep -q socket-patched .venv/lib/python3.12/site-packages/six.py && echo PATCHED || echo upstream)"
cd $w/A
case $mode in hosted) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;; vendored) $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;; esac; echo "  A: the undo: exit $?"; summ $w/undo.json
for f in uv.lock requirements.txt poetry.lock Pipfile.lock; do [ -f $f ] && { cmp -s $f $w/orig-$f && echo "    $f: byte for byte" || echo "    $f: DIFFERS from the original"; }; done
inst "A, after the undo"
cd $w/B; inst "B, after A's undo"
