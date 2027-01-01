#!/bin/sh
# usage: repro.sh <pipenv release>
# Pipenv's side alone, no socket-patch: a Pipfile that names six and requests 2.25.1, locked by Pipenv; six's
# lock entry given the shape a hosted scan writes (`file` with a `#sha256=` fragment, `hashes`, no `version`),
# pointing at PyPI's own wheel; then `pipenv upgrade requests==2.31.0`, which moves urllib3 and idna.
set -u
PV=$1; d=$(mktemp -d); cd "$d"
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nrequests = "==2.25.1"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > lock.log 2>&1
python3 - <<'PY'
import json, urllib.request
w = [f for f in json.load(urllib.request.urlopen('https://pypi.org/pypi/six/1.16.0/json'))['urls'] if f['filename'].endswith('.whl')][0]
h = w['digests']['sha256']
e = json.load(open('Pipfile.lock')); x = e['default']['six']
x.pop('version'); x['file'] = w['url'] + '#sha256=' + h; x['hashes'] = ['sha256:' + h]
json.dump(e, open('Pipfile.lock', 'w'), indent=4, sort_keys=True)
PY
pe sync > sync.log 2>&1
pe upgrade requests==2.31.0 > upgrade.log 2>&1; code=$?
python3 - "$PV" "$code" <<'PY'
import json, sys
d = json.load(open('Pipfile.lock'))['default']; x = d['six']
print('pipenv %s, upgrade requests==2.31.0: exit %s; six keys: %s; urllib3 %s' % (sys.argv[1], sys.argv[2], ','.join(sorted(x)), d['urllib3']['version']))
PY
grep -i 'also updating\|also removing' upgrade.log | sed 's/^/    /'
