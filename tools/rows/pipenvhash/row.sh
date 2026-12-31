#!/bin/bash
# usage: row.sh <work dir> <cli> <tools/rows dir> <port> <pipenv version> [vendored|hosted]
# A Pipfile project (six==1.16.0, idna==3.7) locked and synced by that Pipenv; the scan against
# ../pypi/pyapi.py (six); then what `pipenv requirements --hash` exports for the patched wheel and
# whether pip installs that export into a new venv (hash-checking mode: idna's line carries hashes).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; PORT=$4; PV=$5; MODE=${6:-vendored}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
PYV=${PYV:-3.12}
pe() { uvx -q --python $PYV pipenv==$PV "$@"; }
WHEEL=six-1.16.0-py2.py3-none-any.whl
[ -f "$W/$WHEEL" ] || pip download -q --no-deps six==1.16.0 -d "$W" >/dev/null 2>&1
python3 "$ROWS/pypi/pyapi.py" $PORT "$W/api-$PV-$MODE.log" "$W/$WHEEL" six 1.16.0 six.py > "$W/api-$PV-$MODE.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o GIT_CEILING_DIRECTORIES="$W" "$BIN" "$@" --cwd "$p"; }
d="$W/app-$PV-$MODE"; rm -rf "$d"; mkdir -p "$d"; cd "$d"; git init -q .
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.7"\n\n[dev-packages]\n\n[requires]\npython_version = "%s"\n' "$PYV" > Pipfile
echo "== Pipenv $PV, $MODE"
pe lock > lock.log 2>&1; echo "   lock: exit $?"
pe sync > sync.log 2>&1; echo "   sync: exit $?"
[ -f Pipfile.lock ] || { tail -5 lock.log | sed 's/^/   | /'; exit 0; }
sp . scan --mode $MODE --yes --json > scan.json 2> scan.err; echo "   scan --mode $MODE: exit $? $(python3 -c "
import json
d=json.load(open('scan.json')); acts={}
for e in d.get('events',[]): acts[e['action']]=acts.get(e['action'],0)+1
codes=sorted({e.get('errorCode') or '' for e in d.get('events',[])}-{''})
print(d.get('status'), acts, codes)
for e in d.get('events',[]):
    if e.get('errorCode')=='pypi_pipenv_hash_export_unsupported': print('   warning:', (e.get('reason') or e.get('detail') or str(e))[:330])
for w in d.get('warnings',[]):
    if 'hash' in str(w): print('   warning[]:', str(w)[:330])")"
python3 - <<'PY'
import json
l=json.load(open('Pipfile.lock'))['default']
print('   lock six :', json.dumps(l.get('six'))[:230]); print('   lock idna:', json.dumps({k:(v if k!='hashes' else '[%d hashes]'%len(v)) for k,v in l.get('idna',{}).items()}))
PY
pe requirements --hash > export-hash.txt 2> export-hash.err; echo "   pipenv requirements --hash: exit $?"; grep -v '^-i\|^$' export-hash.txt | cut -c1-200 | sed 's/^/   | /'
rm -rf ../v-$PV-$MODE; python3 -m venv ../v-$PV-$MODE >/dev/null 2>&1
../v-$PV-$MODE/bin/pip install -q --disable-pip-version-check -r export-hash.txt > pip-hash.log 2>&1; code=$?
echo "   pip $(../v-$PV-$MODE/bin/pip --version | awk '{print $2}') install -r <that export>, new venv: exit $code $(grep -m1 -i 'error\|hashes are required' pip-hash.log | cut -c1-200) | six.py ends: $(tail -c 40 ../v-$PV-$MODE/lib/python*/site-packages/six.py 2>/dev/null | tr '\n' ' ')"
pe requirements > export.txt 2> export.err; echo "   pipenv requirements (no --hash): exit $? | $(grep -i six export.txt | cut -c1-160)"
