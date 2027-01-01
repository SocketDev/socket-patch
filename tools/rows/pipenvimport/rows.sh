#!/bin/bash
# usage: [PVS="2027.0.0 2027.0.1"] rows.sh <new work dir> <cli> <port> <hosted|vendored|none> <layout>
# A requirements.txt project (idna 3.6, with or without a constraints file) pinned by the scan, then
# imported into Pipenv: `pipenv install -r requirements.txt` in a copy, per release. Pipenv 2027.0.1
# applies a `-c` file's limits during the import and refuses a contradiction
# (RequirementsConflictError, exit 2). `../pypi/pyapi.py <port> <log> <idna wheel> idna 3.6
# idna/core.py` must be running. `none` is the control: no scan.
#   plain     idna==3.6
#   c_exact   -c constraints.txt; idna==3.6 in both
#   c_hash    -c constraints.txt; idna==3.6 here, the hashes in constraints.txt
#   c_range   -c constraints.txt; idna==3.6 here, idna<4 there
#   c_bare    -c constraints.txt; idna here, idna==3.6 there
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; L=$5; PVS=${PVS:-"2027.0.0 2027.0.1"}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
UW=c05567e9c24a6b9faaa835c4821bad0590fbb9d5779e7caa6e1cc4978e7eb24f; US=9ecdbbd083b06798ae1e86adcbfe8ab1479cf864e4ee30fe4e46a003d12491ca
H="--hash=sha256:$UW --hash=sha256:$US"
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
P=$W/base; mkdir -p "$P"; cd "$P"; git init -q .
case $L in
  plain)   printf 'idna==3.6\n' > requirements.txt;;
  c_exact) printf -- '-c constraints.txt\nidna==3.6\n' > requirements.txt; printf 'idna==3.6\n' > constraints.txt;;
  c_hash)  printf -- '-c constraints.txt\nidna==3.6\n' > requirements.txt; printf 'idna==3.6 %s\n' "$H" > constraints.txt;;
  c_range) printf -- '-c constraints.txt\nidna==3.6\n' > requirements.txt; printf 'idna<4\n' > constraints.txt;;
  c_bare)  printf -- '-c constraints.txt\nidna\n' > requirements.txt; printf 'idna==3.6\n' > constraints.txt;;
  *) echo "unknown layout $L"; exit 2;;
esac
printf '.venv/\n' > .gitignore
python3 -m venv .venv && .venv/bin/pip install -q --disable-pip-version-check -r requirements.txt 2>&1 | tail -1
git add -A >/dev/null; git -c user.email=a@b.c -c user.name=a commit -qm base
echo "== $L, $MODE"
if [ "$MODE" != none ]; then
  out=$(sp . scan --mode $MODE --yes); echo "  scan --mode $MODE: exit $? | $(printf '%s' "$out" | grep -E 'Switched|Vendored|Error|skip' | head -2 | tr '\n' ' ' | cut -c1-200)"
  for f in requirements.txt constraints.txt; do [ -f $f ] && git diff --quiet -- $f || { [ -f $f ] && echo "  $f now: $(tr '\n' '|' < $f | sed "s#http://127.0.0.1:$PORT/patch/pypi/[^ ]*/#PATCH/#g; s/sha256:[0-9a-f]\{58\}/sha256:…/g" | cut -c1-330)"; }; done
  git add -A >/dev/null; git -c user.email=a@b.c -c user.name=a commit -qm scanned
fi
for PV in $PVS; do
  Q=$W/import-$PV; git clone -q "$P" "$Q"; cd "$Q"
  out=$(uvx -q --python 3.12 pipenv==$PV install -r requirements.txt 2>&1); code=$?
  printf '%s\n' "$out" > "$W/import-$PV.log"
  msg=$(printf '%s' "$out" | grep -v '^$' | grep -i -m2 'conflict\|not imported\|error\|cannot\|constraint' | tr '\n' ' ' | sed "s#http://127.0.0.1:$PORT/patch/pypi/[^ ]*/#PATCH/#g" | cut -c1-260)
  pf=$([ -f Pipfile ] && python3 - <<'PY'
import tomllib
d=tomllib.load(open('Pipfile','rb')); e=d.get('packages',{}).get('idna')
print('Pipfile idna =', (str(e)[:110] if e is not None else 'ABSENT'))
PY
)
  lk=$([ -f Pipfile.lock ] && python3 - <<'PY'
import json
e=json.load(open('Pipfile.lock')).get('default',{}).get('idna')
if e is None: print('lock idna: ABSENT')
else:
    src=e.get('file') or e.get('path') or ''
    print('lock idna:', 'PIN' if ('socket' in src or '/patch/' in src) else 'upstream', 'keys='+','.join(sorted(e)))
PY
)
  inst=$(tail -1 .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q -i 'socket\|patch' && echo patched || { [ -f .venv/lib/python*/site-packages/idna/core.py ] && echo upstream || echo 'not installed'; })
  echo "  Pipenv $PV, install -r requirements.txt: exit $code | ${pf:-no Pipfile} | ${lk:-no lock} | idna: $inst | $msg"
  if [ "$MODE" != none ] && [ -f Pipfile.lock ]; then
    v=$(sp . vex --product pkg:generic/app@1 --output vex.json); vc=$?
    st=$([ -f vex.json ] && python3 -c "import json; print(','.join(s['status'] for s in json.load(open('vex.json'))['statements']) or 'no statement')" || echo 'no document')
    echo "      vex: exit $vc, $st $(printf '%s' "$v" | grep -i -m1 'warn\|error' | cut -c1-160)"
  fi
  cd "$P"
done
