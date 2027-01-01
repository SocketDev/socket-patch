#!/bin/bash
# usage: PV=<release> named.sh <scanned base dir> <label>: `pipenv upgrade six` and `pipenv update six`
# (the pinned package named) on copies of a scanned project; then six's lock entry and a fresh venv.
set -u
BASE=$1; PV=${PV:-2027.0.2}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
entry() { python3 - "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]+'/Pipfile.lock'))
e=d.get('default',{}).get('six') or {}
src=e.get('file') or e.get('path') or ''
print('six: %s keys=%s%s' % ('PIN' if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), (' version='+e['version']) if 'version' in e else ''))
PY
}
i=0
for cmd in "upgrade six" "update six" "upgrade six==1.16.0" "lock"; do
  i=$((i+1)); c=$BASE-named-$PV-$i; rm -rf "$c"; cp -r "$BASE" "$c"; rm -rf "$c/.venv"
  ( cd "$c"; pe $cmd > cmd.log 2>&1; x=$?
    rm -rf .venv; pe sync > sync.log 2>&1; s=$?
    echo "  pipenv $cmd: exit $x | $(entry .) | Pipfile: $(grep '^six' Pipfile) | fresh venv sync exit $s: $(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream)" )
done
