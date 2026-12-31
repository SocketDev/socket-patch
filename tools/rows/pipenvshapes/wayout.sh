#!/bin/bash
# usage: [PV=2027.0.0] wayout.sh <work dir> <cli> <port> [hosted|vendored]
# After deploy.sh's `direct` row: what makes `pipenv install --deploy` pass again while the
# patch stays installed? Three hand edits of the scanned project, each tried in a fresh clone:
#   A  the Pipfile names the pin too (`six = {file = "<the lock's file value>"}`), `_meta.hash` set to the
#      new Pipfile hash by hand (no relock)
#   B  the same Pipfile edit, then `pipenv lock` (Pipenv writes the entry itself)
#   C  the lock entry keeps `version` beside `file`
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=${4:-hosted}; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
ent() { python3 -c "
import json; e=json.load(open('Pipfile.lock')); x=e['default'].get('six') or {}
print('six in Pipfile.lock: keys=' + ','.join(sorted(x)))"; }
base=$W/base; rm -rf "$W"; mkdir -p "$base"; cd "$base"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > "$W/make.log" 2>&1; git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
sp scan --mode $MODE --yes --json $API > "$W/scan.json" 2> "$W/scan.err"; echo "== Pipenv $PV: $MODE scan exit $?; $(ent)"; $G add -A; $G commit -qm scanned
row() { # label
  local d=$W/$1; git clone -q "$base" "$d"; cd "$d"
  case $1 in
    A) python3 - <<'PY'
import json,re,hashlib,subprocess
e=json.load(open('Pipfile.lock')); f=e['default']['six']['file']
t=open('Pipfile').read().replace('six = "==1.16.0"', 'six = {file = "%s"}' % f); open('Pipfile','w').write(t)
PY
       h=$(pe run python -c 'print(1)' >/dev/null 2>&1; uvx -q --python 3.12 --from pipenv==$PV python -c "
from pipenv.project import Project
print(Project().pipfile.calculate_hash())" 2>/dev/null | tail -1)
       python3 - "$h" <<'PY'
import json,sys
e=json.load(open('Pipfile.lock')); e['_meta']['hash']['sha256']=sys.argv[1]; json.dump(e,open('Pipfile.lock','w'),indent=4,sort_keys=True); open('Pipfile.lock','a').write('\n')
PY
       rm -rf .venv;;
    B) python3 - <<'PY'
import json
e=json.load(open('Pipfile.lock')); f=e['default']['six']['file']
t=open('Pipfile').read().replace('six = "==1.16.0"', 'six = {file = "%s"}' % f); open('Pipfile','w').write(t)
PY
       pe lock > "$W/$1.lock.log" 2>&1; echo "    pipenv lock: exit $?"; rm -rf .venv;;
    C) python3 - <<'PY'
import json
e=json.load(open('Pipfile.lock')); e['default']['six']['version']='==1.16.0'; json.dump(e,open('Pipfile.lock','w'),indent=4,sort_keys=True); open('Pipfile.lock','a').write('\n')
PY
       ;;
  esac
  echo "  $1: Pipfile: $(grep '^six' Pipfile | cut -c1-70)…; $(ent)"
  $G add -A; $G commit -qm "$1"; local c=$W/$1-clone; git clone -q "$d" "$c"; cd "$c"
  pe install --deploy > "$c.deploy.log" 2>&1; echo "    fresh clone, pipenv install --deploy: exit $?; six: $(six .); $(grep -m1 -i 'cannot deploy\|out of date' "$c.deploy.log" | cut -c1-160)"
  rm -rf .venv; pe sync > "$c.sync.log" 2>&1; echo "    fresh clone, pipenv sync: exit $?; six: $(six .)"
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$c.vex.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$c.vex.out" 2>&1; fi; echo "    vex: exit $?; $(python3 -c "import json;d=json.load(open('vex.json'));print([(s['status'], s.get('justification')) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$c.vex.out" | head -2 | cut -c1-260 | tr '\n' ' '))"
  [ $MODE = vendored ] && { sp vendor --check > "$c.vcheck.out" 2>&1; echo "    vendor --check: exit $?"; }
  if [ $MODE = hosted ]; then sp rollback --yes --json $API > "$c.undo.json" 2> "$c.undo.err"; else sp vendor --revert --yes --json $API > "$c.undo.json" 2> "$c.undo.err"; fi; echo "    the undo: exit $?; changed: $(git status --short | tr '\n' ' '); $(ent)"
}
for r in A B C; do row $r; done
