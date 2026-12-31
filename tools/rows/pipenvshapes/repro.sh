#!/bin/sh
# usage: repro.sh <pipenv release>      (needs uvx and python3; no socket-patch, no patch API)
# A Pipfile that names six, and a Pipfile.lock whose six entry has the shape a hosted scan writes:
# `file` (a wheel URL with a `#sha256=` fragment) and `hashes`, no `version`. The wheel is PyPI's own.
set -u
PV=$1; d=$(mktemp -d); cd "$d"
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > lock.log 2>&1
pe install --deploy > before.log 2>&1; echo "pipenv $PV, the lock as Pipenv wrote it: install --deploy exit $?"; rm -rf .venv
python3 - <<'PY'
import json, urllib.request
w = [f for f in json.load(urllib.request.urlopen('https://pypi.org/pypi/six/1.16.0/json'))['urls'] if f['filename'].endswith('.whl')][0]
h = w['digests']['sha256']
e = json.load(open('Pipfile.lock')); x = e['default']['six']
x.pop('version'); x['file'] = w['url'] + '#sha256=' + h; x['hashes'] = ['sha256:' + h]
json.dump(e, open('Pipfile.lock', 'w'), indent=4, sort_keys=True)
PY
pe install --deploy > deploy.log 2>&1; echo "pipenv $PV, six as a file entry:          install --deploy exit $?  $(grep -m1 'Cannot deploy' deploy.log)"; rm -rf .venv
pe sync > sync.log 2>&1;               echo "pipenv $PV, six as a file entry:          sync exit $?"
pe verify > verify.log 2>&1;           echo "pipenv $PV, six as a file entry:          verify exit $?"
