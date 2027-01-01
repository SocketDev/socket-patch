#!/bin/bash
# PV=<pipenv release> named.sh <a scanned base of rows.sh> <new work dir>
# #3152's first option under the upgrade of another package: the Pipfile names the pin too
# (`six = {file = "<the lock's file value>"}`, `_meta.hash` set to the new Pipfile hash by hand), then
# `pipenv upgrade requests==2.31.0` and `pipenv install requests==2.31.0`; six's lock entry and a new venv.
# No `rm -rf`: the work directory must be new.
set -u
BASE=$1; W=$2; PV=${PV:-2027.0.5}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
entry() { python3 -I - "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]+'/Pipfile.lock'))['default']; e=d.get('six') or {}
src=e.get('file') or e.get('path') or ''
v=lambda n: (d.get(n) or {}).get('version','-')
print('six: %s keys=%s%s' % ('PIN' if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), (' version='+e['version']) if 'version' in e else ''), '| requests', v('requests'), 'urllib3', v('urllib3'))
PY
}
mkdir -p "$W" || exit 1
i=0
for cmd in "upgrade requests==2.31.0" "install requests==2.31.0"; do
  i=$((i+1)); c=$W/named-$PV-$i; mkdir "$c" || exit 1; cp "$BASE/Pipfile" "$BASE/Pipfile.lock" "$c/"; [ -d "$BASE/.socket" ] && cp -r "$BASE/.socket" "$c/"
  ( cd "$c"
    python3 -I - <<'PY'
import json
e=json.load(open('Pipfile.lock')); x=e['default']['six']; k='file' if 'file' in x else 'path'
t=open('Pipfile').read().replace('six = "==1.16.0"', 'six = {%s = "%s"}' % (k, x[k])); open('Pipfile','w').write(t)
PY
    h=$(uvx -q --python 3.12 --from pipenv==$PV python -c "
from pipenv.project import Project
print(Project().pipfile.calculate_hash())" 2>/dev/null | tail -1)
    python3 -I - "$h" <<'PY'
import json,sys
e=json.load(open('Pipfile.lock')); e['_meta']['hash']['sha256']=sys.argv[1]; json.dump(e,open('Pipfile.lock','w'),indent=4,sort_keys=True); open('Pipfile.lock','a').write('\n')
PY
    pe sync > sync.log 2>&1; s0=$?
    pe $cmd > cmd.log 2>&1; x=$?
    mv .venv venv-used 2>/dev/null; pe sync > sync2.log 2>&1; s=$?
    echo "  [$PV] Pipfile: $(grep '^six' Pipfile | cut -c1-60)… | first sync exit $s0 | pipenv $cmd: exit $x | $(entry .) | fresh venv sync exit $s: $(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream) | pipenv said: $(grep -i -m2 'Also updating\|Also removing' cmd.log | tr '\n' ' ')" )
done
