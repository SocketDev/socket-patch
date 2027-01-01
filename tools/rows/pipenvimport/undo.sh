#!/bin/bash
# usage: [PV=2027.0.5] undo.sh <an import-<release> directory of rows.sh (vendored)> <cli> <port>
# After `pipenv install -r requirements.txt` imported a vendored requirements.txt, the Pipfile and the
# Pipfile.lock name the committed wheel by an absolute file:// URL of Pipenv's writing. Pipenv 2027.0.4 and
# later keep that URL percent-encoded (`my%20project`, `demo%20%231`). The rows: the two values, `vendor
# --check`, then on a copy (`cp -a`, beside the original) `vendor --revert --json`, what is left of the
# wheel, and a new venv synced from the lock.
set -u
Q=$(cd "$1" && pwd); BIN=$2; PORT=$3; PV=${PV:-2027.0.5}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
vals() { python3 -I - "$1" <<'PY'
import json,sys,tomllib,os
p=sys.argv[1]; root=os.path.dirname(p.rstrip('/'))
e=tomllib.load(open(p+'/Pipfile','rb')).get('packages',{}).get('idna')
l=json.load(open(p+'/Pipfile.lock')).get('default',{}).get('idna') or {}
short=lambda s: (s or 'ABSENT').replace(os.path.dirname(os.path.dirname(root)), '<work>')[:170]
print('    Pipfile idna:', short(str(e)))
print('    lock idna   :', ', '.join('%s=%s' % (k, short(str(l[k]))) for k in sorted(l) if k in ('file','path','version')))
PY
}
codes() { python3 -I - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print("unparsed:", e); sys.exit()
out=[]
def walk(x):
    if isinstance(x,dict):
        for k in ("errorCode","code"):
            if isinstance(x.get(k),str): out.append(x[k])
        for v in x.values(): walk(v)
    elif isinstance(x,list):
        for v in x: walk(v)
walk(d); print("status", d.get("status"), "codes", sorted(set(out)))
PY
}
echo "== $(basename "$(dirname "$Q")" | cut -c1-40) in '$(basename "$(dirname "$(dirname "$Q")")")', Pipenv $PV"
vals "$Q"
out=$(sp "$Q" vendor --check --offline); echo "    vendor --check --offline: exit $? $(printf '%s' "$out" | tail -1 | cut -c1-160)"
C="$Q.undo-$$"; cp -a "$Q" "$C"; cd "$C"
sp "$C" vendor --revert --yes --json > "$C.undo.json" 2> "$C.undo.err"; echo "    vendor --revert --json: exit $?; $(codes "$C.undo.json")"
echo "    wheel under .socket/vendor after the undo: $(find .socket -name '*.whl' 2>/dev/null | wc -l); requirements.txt: $(tr '\n' '|' < requirements.txt | cut -c1-80)"
vals "$C"
mv .venv "$C.venv-used" 2>/dev/null; out=$(uvx -q --python 3.12 pipenv==$PV sync 2>&1); code=$?
echo "    a new venv, pipenv sync: exit $code; idna: $(tail -1 .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q -i 'socket\|patch' && echo patched || { ls .venv/lib/python*/site-packages/idna/core.py >/dev/null 2>&1 && echo upstream || echo 'not installed'; }) $(printf '%s' "$out" | grep -i -m1 'error\|No such file\|not found' | cut -c1-200)"
