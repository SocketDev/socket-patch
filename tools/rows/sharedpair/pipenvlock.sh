#!/bin/bash
# usage: [PV=2027.0.2] sharedlock.sh <new work dir> <cli> <port> <hosted|vendored> [json]
# A Pipenv project at the root and a second one in svc/ that shares the root's lock through a symlink
# (svc/Pipfile.lock -> ../Pipfile.lock, the two Pipfiles equal). `../pypi/pyapi.py <port> <log> <six wheel>
# six 1.16.0 six.py` running. `pipenv sync` in each before the scan, after it, and after the undo.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; JSON=${5:-}; PV=${PV:-2027.0.2}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/repo; mkdir -p "$d/svc"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
cp Pipfile svc/Pipfile; pe lock > "$W/make.log" 2>&1 || { echo "pipenv lock failed"; tail -3 "$W/make.log"; exit 1; }
ln -s ../Pipfile.lock svc/Pipfile.lock
git init -q .; printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo upstream) || echo "not installed"; }
sync() { # sync <label>: a fresh clone, pipenv sync at the root and in svc
  local c="$W/clone-$1"; rm -rf "$c"; git clone -q "$d" "$c"
  ( cd "$c"; pe sync > "$W/sync-$1-root.log" 2>&1; echo "    [$1] root: pipenv sync exit $?; six: $(six .)"
    cd svc; pe sync > "$W/sync-$1-svc.log" 2>&1; x=$?; echo "    [$1] svc (lock is $(stat -c %F Pipfile.lock) -> $(readlink Pipfile.lock)): pipenv sync exit $x; six: $(six .); $(grep -i -m1 'does not exist\|No such file\|not found\|error' "$W/sync-$1-svc.log" | tr -s ' ' | cut -c1-220)" )
}
echo "== Pipenv $PV, $MODE${JSON:+, --json}: root Pipfile.lock regular, svc/Pipfile.lock -> ../Pipfile.lock"
sync before
sp scan --mode $MODE --yes ${JSON:+--json} $API > "$W/scan.out" 2> "$W/scan.err"; echo "  scan --mode $MODE${JSON:+ --json} at the root: exit $?"
if [ -n "$JSON" ]; then python3 - "$W/scan.out" <<'PY'
import json,sys
e=json.load(open(sys.argv[1])); print('    status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}); 
for w in e.get('warnings') or []: print('    warning', w.get('code'), '|', (w.get('detail') or '')[:230])
if e.get('error'): print('    error', json.dumps(e['error'])[:300])
PY
else sed 's/^/    out| /' "$W/scan.out" | cut -c1-200; grep -v 'api-token\|Got: tok\|^Warning: Pipenv\|^Warning: `pipenv' "$W/scan.err" | sed 's/^/    err| /' | cut -c1-420; fi
echo "    changed: $(git status --short | tr '\n' ' ')"
echo "    six in the lock: $(python3 -c "
import json; e=json.load(open('Pipfile.lock'))['default']['six']; print(e.get('file') or e.get('path') or ('version '+e.get('version','')))" | cut -c1-120)"
$G add -A; $G commit -qm scanned --allow-empty
sync after
( cd svc; sp vex --offline -O "$W/svc-vex.json" > "$W/svc-vex.out" 2>&1; echo "    svc: vex --offline exit $?: $(grep -v 'api-token\|Got: tok' "$W/svc-vex.out" | tail -1 | cut -c1-200)" )
if [ $MODE = vendored ]; then sp vendor --revert --yes $API > "$W/undo.out" 2>&1; else sp rollback --yes $API > "$W/undo.out" 2>&1; fi; echo "  the undo at the root: exit $?; changed: $(git status --short | tr '\n' ' ')"
$G add -A; $G commit -qm undone --allow-empty
sync undone
