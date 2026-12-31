#!/bin/sh
# usage: repro.sh <pipenv release>. Pipenv's side alone, no socket-patch: a lock entry of the shape a hosted
# scan writes (`file` with a `#sha256=` fragment, `hashes`, no `version`), pointing at PyPI's own wheel.
set -u
PV=$1; d=$(mktemp -d); cd "$d"
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
gate() { pe audit --locked > audit.log 2>&1 < /dev/null; echo "pipenv $PV, $1: audit --locked exit $?  $(grep -i -E 'Cannot|No known|Found' audit.log | tail -1 | tr -s ' ' | cut -c1-110)"; }
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > lock.log 2>&1; pe sync > sync.log 2>&1; .venv/bin/python -m pip install -q 'pip-audit>=2.7.0' > pip.log 2>&1
gate "the lock as Pipenv wrote it  "
python3 - <<'PY'
import json, urllib.request
w = [f for f in json.load(urllib.request.urlopen('https://pypi.org/pypi/six/1.16.0/json'))['urls'] if f['filename'].endswith('.whl')][0]
h = w['digests']['sha256']
e = json.load(open('Pipfile.lock')); x = e['default']['six']
x.pop('version'); x['file'] = w['url'] + '#sha256=' + h; x['hashes'] = ['sha256:' + h]
json.dump(e, open('Pipfile.lock', 'w'), indent=4, sort_keys=True)
PY
gate "six as a file entry          "
python3 - <<'PY'
import json
e = json.load(open('Pipfile.lock')); e['default']['six']['version'] = '==1.16.0'
json.dump(e, open('Pipfile.lock', 'w'), indent=4, sort_keys=True)
PY
gate "the file entry with a version"
rm -rf .venv; pe sync > sync2.log 2>&1; echo "pipenv $PV, the file entry with a version: sync exit $?"
