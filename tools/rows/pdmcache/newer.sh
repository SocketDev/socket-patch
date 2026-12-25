#!/bin/bash
# usage: newer.sh <label> <hosted|vendored> <1|2>     env: ROWS_HOME, PDM, PORT (8473)
# A newer patch of the same release over PDM's install.cache. Phase 1: the scan and the install of the first
# patch (a cold cache). Restart pyapi.py on the same port with PYAPI_UUID=<another uuid> and
# PYAPI_MARKER=$'\n# socket-patched-v2\n', then phase 2: the scan again, the installs, `vex`.
S=${ROWS_HOME:?}; label=$1; mode=$2; phase=$3; PORT=${PORT:-8473}; PDM=${PDM:?}
w=$S/pdmnewer/$label-$mode; [ $phase = 1 ] && { rm -rf $w; mkdir -p $w/A $w/home; }; cd $w/A
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache PDM_CACHE_DIR=$w/pdmcache PDM_CHECK_UPDATE=0 PDM_IGNORE_SAVED_PYTHON=1 HOME=$w/home
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
NP="env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy -u HTTP_PROXY -u http_proxy"
six() { local f; f=$(.venv/bin/python -c 'import six; print(six.__file__)' 2>/dev/null) || { echo "      six: NOT INSTALLED"; return; }
  if grep -q 'socket-patched-v2' "$f"; then echo "      six: the NEWER patch"; elif grep -q 'socket-patched' "$f"; then echo "      six: the FIRST patch"; else echo "      six: upstream"; fi; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; local rc=$?; if [ $rc -ne 0 ]; then $NP "$@" > $w/$tag.log 2>&1; rc=$?; fi
  echo "    $tag: exit $rc $(grep -v '^$' $w/$tag.log | tail -1 | cut -c1-120)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:330])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:330])
if e.get('error'): print('    E', e.get('error'))
"; }
if [ $phase = 1 ]; then
  printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[tool.pdm]\ndistribution = false\n' > pyproject.toml
  $PDM config -l install.cache true > /dev/null 2>&1; uv venv -q .venv --python 3.12; $PDM lock > $w/lock.log 2>&1 || { echo "pdm lock failed"; exit 1; }
  echo "== $label: $mode, the first patch"
  $SP scan --mode $mode --yes --json $API > $w/scan1.json 2> $w/scan1.err; echo "  scan exit $?"; summ $w/scan1.json
  run install-first-patch $PDM install
  cp pdm.lock $w/lock.first
else
  echo "== $label: $mode, the newer patch"
  $SP scan --mode $mode --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  scan exit $?"; summ $w/scan2.json
  cmp -s pdm.lock $w/lock.first && echo "  pdm.lock: UNCHANGED" || echo "  pdm.lock: moved to the newer patch ($(diff $w/lock.first pdm.lock | grep -c '^>') lines)"
  run install-newer $PDM install
  run sync-reinstall-newer $PDM sync --reinstall
  $SP vex --json $API --product pkg:pypi/demo@0.1.0 --output $w/vex.json > $w/vex.out 2> $w/vex.err; echo "    vex: exit $? $(python3 -c "
import json; d=json.load(open('$w/vex.json')); print([(s.get('status'), s.get('vulnerability',{}).get('name')) for s in d.get('statements',[])])" 2>&1 | tail -1 | cut -c1-160)"; summ $w/vex.out | grep -v '^  status'
  echo "  a third scan"; $SP scan --mode $mode --yes --json $API > $w/scan3.json 2> $w/scan3.err; echo "  scan exit $?"; summ $w/scan3.json
  echo "  a new environment"; rm -rf .venv; uv venv -q .venv --python 3.12; run new-environment $PDM install
fi
