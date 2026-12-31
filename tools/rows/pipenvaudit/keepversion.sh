#!/bin/bash
# usage: [PV=2027.0.0] keepversion.sh <a work dir rows.sh made> <cli> <port> <hosted|vendored>
# A hand edit of the pinned project: `"version": "==3.6"` beside the pin's `file`. Then a fresh clone's
# `pipenv sync`, the lock audit and the SBOM, and socket-patch's own readers (vex, the check, a second
# scan, the undo). No socket-patch command writes this state; it asks whether the entry could keep `version`.
set -u
W=$(cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 --with 'pip-audit>=2.7.0' pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
k=$W/keep; rm -rf "$k" "$k"-clone; git clone -q "$W/proj" "$k"; cd "$k"
python3 - <<'PY'
import json,re
t=open('Pipfile.lock').read(); e=json.loads(t); e['default']['idna']['version']='==3.6'
open('Pipfile.lock','w').write(json.dumps(e, indent=4, sort_keys=True)+'\n')
PY
$G add -A; $G commit -qm 'version kept beside the pin'
ent() { python3 -c "
import json; x=json.load(open('Pipfile.lock'))['default'].get('idna') or {}
print('idna: ' + ', '.join(k + ('=' + str(x[k])[:40] if k in ('version','file','path') else '') for k in sorted(x)))"; }
mark() { tail -1 .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream; }
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('no json:', open(sys.argv[1]).read()[:200].replace('\n',' ')); sys.exit()
if 'statements' in e: print('vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [w.get('code') for w in (e.get('warnings') or [])], (e.get('error') or {}) if isinstance(e.get('error'),dict) else e.get('error') or '')" "$1" | cut -c1-300; }
echo "== Pipenv $PV, $MODE, version kept: $(ent)"
git clone -q "$k" "$k-clone"; ( cd "$k-clone"
  pe sync > "$W/keep-sync.log" 2>&1; echo "  fresh clone, pipenv sync: exit $?; installed idna: $(mark)"
  out=$(pe audit --locked 2>&1 < /dev/null); echo "  pipenv audit --locked: exit $?; $(printf '%s' "$out" | grep -i -E 'Cannot|Found|No known|Error' | head -2 | tr '\n' '|' | cut -c1-200)"
  out=$(pe audit --locked --lockfile Pipfile.lock 2>&1 < /dev/null); echo "  pipenv audit --locked --lockfile Pipfile.lock: exit $?; $(printf '%s' "$out" | grep -i -E 'Cannot|Found|No known|Error' | head -2 | tr '\n' '|' | cut -c1-200)"
  pe sbom --output-file "$W/keep-sbom.json" > /dev/null 2>&1; echo "  pipenv sbom: exit $?; $(python3 -c "
import json,sys
for c in json.load(open(sys.argv[1])).get('components',[]):
    if c.get('name')=='idna': print('version=%r purl=%r' % (c.get('version'), c.get('purl')))" "$W/keep-sbom.json")"
  pe verify > /dev/null 2>&1; echo "  pipenv verify: exit $?"
  rm -rf .venv; pe install --deploy > "$W/keep-deploy.log" 2>&1; echo "  pipenv install --deploy (#3152 on 2027): exit $?; installed idna: $(mark); $(grep -m1 -i 'cannot deploy' "$W/keep-deploy.log" | cut -c1-90)" )
sp vex --product pkg:pypi/demo@0.1.0 -O "$W/keep-vex.json" $API > "$W/keep-vex.out" 2>&1; echo "  socket-patch vex: exit $?; $( [ -s "$W/keep-vex.json" ] && summ "$W/keep-vex.json" || tail -2 "$W/keep-vex.out" | tr '\n' ' ' | cut -c1-200)"
if [ $MODE = vendored ]; then sp vendor --check --json $API > "$W/keep-check.json" 2>&1; echo "  vendor --check: exit $?; $(summ "$W/keep-check.json")"; fi
sp scan --mode $MODE --yes --json $API > "$W/keep-scan2.json" 2> "$W/keep-scan2.err"; echo "  a second scan: exit $?; $(summ "$W/keep-scan2.json"); changed: $(git status --short | tr '\n' ' '); $(ent)"
git checkout -q -- . 2>/dev/null
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$W/keep-undo.json" 2> "$W/keep-undo.err"; else sp rollback --yes --json $API > "$W/keep-undo.json" 2> "$W/keep-undo.err"; fi
echo "  the undo: exit $?; $(summ "$W/keep-undo.json"); $(ent); lock equals the pre-scan lock: $(git diff --quiet HEAD~2 -- Pipfile.lock && echo yes || echo no)"
