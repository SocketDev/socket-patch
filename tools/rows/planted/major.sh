#!/bin/bash
# usage: major.sh <label>     (after `planted.sh <label>`, in its project)
# SOCKET_PIPENV_MAJOR against the contract's Pipenv paragraph: a value that
# parses pins the installer without a spawn (7 to 2017: `path` references in
# hosted mode, a refusal in vendored mode; 2018 and later: `file`), anything
# else is ignored and the probe runs. A `pipenv` that only records its call
# sits on an absolute PATH entry, so a spawn is visible.
S=${ROWS_HOME:?}; label=$1; PORT=${PORT:-8473}; w=$S/planted/$label; cd $w/proj || exit 1
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost; unset VIRTUAL_ENV
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
mkdir -p $w/onlypipenv; cp bin/pipenv $w/onlypipenv/pipenv
key() { python3 -c "
import json; e=json.load(open('Pipfile.lock'))['default']['six']; print({k:v for k,v in e.items() if k in ('file','path','version','index')})" | cut -c1-150; }
row() { local val="$1" mode=$2; git checkout -q -- . 2>/dev/null; rm -rf .socket $w/marks/pm-*
  if [ "$val" = "(unset)" ]; then env -u SOCKET_PIPENV_MAJOR PLANT_TAG=pm-1 PATH="$w/onlypipenv:$PATH" $SP scan --mode $mode --yes --json $API > $w/pm.json 2> $w/pm.err
  else SOCKET_PIPENV_MAJOR="$val" PLANT_TAG=pm-1 PATH="$w/onlypipenv:$PATH" $SP scan --mode $mode --yes --json $API > $w/pm.json 2> $w/pm.err; fi
  local ex=$?; local spawned=$( [ -f $w/marks/pm-1 ] && echo "pipenv spawned x$(wc -l < $w/marks/pm-1)" || echo "no spawn")
  echo "SOCKET_PIPENV_MAJOR=$val, $mode: exit $ex; $spawned; lock entry $(key)"
  python3 -c "
import json; e=json.load(open('$w/pm.json'))
for wv in e.get('warnings',[]):
    if 'pipenv' in (wv.get('code') or ''): print('   W',wv.get('code'),(wv.get('detail') or '')[:210])
for ev in e.get('events',[]):
    if 'pipenv_installer' in (ev.get('errorCode') or ''): print('   E',ev.get('action'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:210])
"; }
for v in "(unset)" 2026 2026.15.0 11 v11.10.4 " 11 " 2018 2017 6 0 eleven "" "pipenv, version 11.10.4" 11.x -11; do row "$v" hosted; done
for v in "(unset)" 2026 11 2018 2017 eleven; do row "$v" vendored; done
git checkout -q -- . 2>/dev/null; rm -rf .socket
