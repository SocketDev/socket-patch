#!/bin/bash
# usage: oldkeep.sh <new work dir> <cli> <port> <hosted|vendored> <pipenv release> [python, default by release]
# Does an older Pipenv install the patched wheel from a pin that keeps `"version": "==3.6"` beside `file`?
# The release runs in its own uv venv (Python 3.8.20 up to 2022, 3.12 after, as scripts/backtest-pipenv.py pairs
# them, with its pip 24.0 and setuptools pins). A fresh clone's `pipenv sync` of the scan's own commit is the control; the second clone has the hand edit.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=$5
case $PV in 2018.*|2020.*|2021.*|2022.*) PY=${6:-3.8.20};; *) PY=${6:-3.12};; esac
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1
case $PV in 2018.*|2020.*|2021.*|2022.*) ST=setuptools==57.5.0;; *) ST=setuptools==69.5.1;; esac
uv venv -q --python $PY "$W/tool" > "$W/tool.log" 2>&1 && uv pip install -q --python "$W/tool/bin/python" pipenv==$PV pip==24.0 $ST >> "$W/tool.log" 2>&1 || { echo "== Pipenv $PV: no tool venv"; tail -2 "$W/tool.log"; exit 1; }
export PIPENV_PYTHON="$W/tool/bin/python"
pe() { env PATH="$W/tool/bin:$PATH" "$W/tool/bin/pipenv" "$@"; }
venv() { pe --python "$W/tool/bin/python" > /dev/null 2>&1; }   # 2020 to 2022 ignore PIPENV_PYTHON and take the newest python3 on PATH
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/proj; mkdir -p "$d"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nidna = "==3.6"\nsix = "==1.16.0"\n\n[dev-packages]\n' > Pipfile
venv; pe lock > "$W/make.log" 2>&1 || { echo "== Pipenv $PV: pipenv lock failed: $(tail -1 "$W/make.log" | cut -c1-200)"; exit 1; }
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
keys() { python3 -c "
import json; x=json.load(open('Pipfile.lock'))['default'].get('idna') or {}; print(','.join(sorted(x)))"; }
mark() { f=$(ls .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo upstream) || echo "not installed"; }
sp scan --mode $MODE --yes --json $API > "$W/scan.json" 2> "$W/scan.err"; rc=$?
$G add -A; $G commit -qm pinned --allow-empty
line="== Pipenv $PV (Python $PY), $MODE: scan exit $rc; as written ($(keys)):"
git clone -q "$d" "$W/asis"; ( cd "$W/asis"; venv; pe sync > "$W/asis.log" 2>&1; echo "$line sync exit $?, $(mark);" ) | tr '\n' ' '
python3 - <<'PY'
import json
e=json.load(open('Pipfile.lock')); e['default']['idna']['version']='==3.6'
open('Pipfile.lock','w').write(json.dumps(e, indent=4, sort_keys=True)+'\n')
PY
$G add -A; $G commit -qm 'version kept'
git clone -q "$d" "$W/kept"; ( cd "$W/kept"; venv; pe sync > "$W/kept.log" 2>&1; rc=$?; m=$(mark); pe install --deploy > "$W/kept-deploy.log" 2>&1; echo "version kept ($(keys)): sync exit $rc, $m; install --deploy exit $?, $(mark)" )
