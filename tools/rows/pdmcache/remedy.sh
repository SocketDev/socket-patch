#!/bin/bash
# usage: remedy.sh <label> <hosted|vendored> <off|rm>     env: ROWS_HOME, PDM, PORT (8473)
# The ways out of modes.sh's rows, on a project that installed the upstream build with install.cache on:
#   off: `pdm config -l install.cache false`, then `pdm sync --reinstall` (after the scan, and after the undo)
#   rm:  delete `<cache>/packages/<wheel>.cache`, then `pdm sync --reinstall` (the cache stays on)
S=${ROWS_HOME:?}; label=$1; mode=$2; how=$3; PORT=${PORT:-8473}; PDM=${PDM:?}
w=$S/pdmremedy/$label-$mode-$how; rm -rf $w; mkdir -p $w/A $w/home; cd $w/A
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache PDM_CACHE_DIR=$w/pdmcache PDM_CHECK_UPDATE=0 PDM_IGNORE_SAVED_PYTHON=1 HOME=$w/home
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
NP="env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy -u HTTP_PROXY -u http_proxy"
D=$PDM_CACHE_DIR/packages/six-1.16.0-py2.py3-none-any.whl.cache
six() { local f; f=$(.venv/bin/python -c 'import six; print(six.__file__)' 2>/dev/null) || { echo "      six: NOT INSTALLED"; return; }
  local kind=file; [ -L "$f" ] && kind=link; grep -q 'socket-patched' "$f" && echo "      six: PATCHED ($kind)" || echo "      six: upstream ($kind)"; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; local rc=$?; if [ $rc -ne 0 ]; then $NP "$@" > $w/$tag.log 2>&1; rc=$?; fi
  echo "    $tag: exit $rc $(grep -v '^$' $w/$tag.log | tail -1 | cut -c1-120)"; six; }
remedy() { case $how in
  off) $PDM config -l install.cache false > /dev/null 2>&1; echo "    pdm config -l install.cache false: exit $?";;
  rm)  rm -rf $D; echo "    rm -rf <cache>/packages/six-1.16.0-py2.py3-none-any.whl.cache";;
  esac; }
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[tool.pdm]\ndistribution = false\n' > pyproject.toml
$PDM config -l install.cache true > /dev/null 2>&1; uv venv -q .venv --python 3.12; $PDM lock > $w/lock.log 2>&1 || { echo "pdm lock failed"; exit 1; }
cp pdm.lock $w/lock.orig
echo "== $label: $mode, the way out: $how"
run first-install $PDM install
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"
run sync-reinstall-before-the-remedy $PDM sync --reinstall
remedy
run sync-reinstall-after-the-remedy $PDM sync --reinstall
$SP vex --json $API --product pkg:pypi/demo@0.1.0 --output $w/vex.json > $w/vex.out 2> $w/vex.err; echo "    vex: exit $? warnings: $(python3 -c "import json; print([x.get('code') for x in json.load(open('$w/vex.out')).get('warnings',[])])" 2>&1 | tail -1)"
case $mode in hosted) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;; vendored) $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;; esac; echo "  undo exit $?"
cmp -s pdm.lock $w/lock.orig && echo "  pdm.lock: byte for byte" || echo "  pdm.lock: DIFFERS"
[ $how = rm ] && run sync-reinstall-before-the-remedy-2 $PDM sync --reinstall
remedy
run sync-reinstall-after-the-undo $PDM sync --reinstall
