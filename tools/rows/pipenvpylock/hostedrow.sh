#!/bin/bash
# row.sh <work> <cli> <port>: a Pipfile project locked and synced by Pipenv $PV (default 2026.14.4),
# a hosted scan against pyapi.py, then Pipenv's own frozen installs into a new venv, and the undo.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2026.14.4}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
pe() { uvx -q pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
rm -rf "$W/app"; mkdir -p "$W/app"; cd "$W/app"; git init -q .
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock >/dev/null 2>&1; echo "lock: exit=$?"
pe sync >/dev/null 2>&1; echo "sync: exit=$? $(tail -1 .venv/lib/python*/site-packages/six.py | cut -c1-60)"
cp Pipfile.lock ../Pipfile.lock.before
out=$(sp . scan --mode hosted --yes); echo "scan --mode hosted: exit=$?"; printf '%s\n' "$out" | sed 's/^/  | /' | cut -c1-700
grep -n -A8 '"six"' Pipfile.lock | cut -c1-200
for cmd in "sync" "install --deploy" "verify"; do
  rm -rf .venv; out=$(pe $cmd 2>&1); code=$?
  echo "pipenv $cmd (new venv): exit=$code $(tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-60)"
  [ $code -ne 0 ] && printf '%s\n' "$out" | tail -12 | sed 's/^/  | /' | cut -c1-300
done
out=$(pe requirements --hash 2>&1); echo "pipenv requirements --hash: exit=$?"; printf '%s\n' "$out" | grep -i six | cut -c1-240
out=$(sp . vex); echo "vex: exit=$? $(printf '%s\n' "$out" | grep -c not_affected) not_affected"
out=$(sp . rollback --yes); echo "rollback: exit=$?"; printf '%s\n' "$out" | sed 's/^/  | /' | cut -c1-400
cmp -s Pipfile.lock ../Pipfile.lock.before && echo "Pipfile.lock restored byte for byte" || { echo "Pipfile.lock differs:"; diff ../Pipfile.lock.before Pipfile.lock | head -20; }
rm -rf .venv; pe sync >/dev/null 2>&1; echo "sync after the undo (new venv): exit=$? $(tail -1 .venv/lib/python*/site-packages/six.py | cut -c1-60)"
git status --short | head
