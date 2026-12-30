#!/bin/bash
# MODE=hosted|vendored PV=<release> pipenv_row.sh <work> <cli> <port>: ../pipenvpylock/hostedrow.sh without `rm -rf` (the sandbox refuses it):
# each row gets a new directory and an old venv is moved aside. PV picks the Pipenv release.
# A Pipfile project locked and synced by Pipenv $PV, a hosted scan against ../pypi/pyapi.py, Pipenv's own
# frozen installs into a new venv, `requirements --hash`, vex, the undo, and a last sync.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2026.14.4}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
APP=$W/app-${MODE:-hosted}-$PV-$$; mkdir -p "$APP" "$W/aside"; cd "$APP"; git init -q .
n=0; aside() { n=$((n+1)); [ -e .venv ] && mv .venv "$W/aside/venv-$PV-$$-$n"; }
six() { tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-60; }
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock >lock.log 2>&1; echo "lock: exit=$?"
pe sync >sync.log 2>&1; echo "sync: exit=$? $(six)"
cp Pipfile.lock ../Pipfile.lock.before-$PV
out=$(sp . scan --mode ${MODE:-hosted} --yes); echo "scan --mode ${MODE:-hosted}: exit=$?"; printf '%s\n' "$out" | sed 's/^/  | /' | cut -c1-700
grep -n -A8 '"six"' Pipfile.lock | cut -c1-200
for cmd in "install --deploy" "verify" "install" "sync"; do
  aside; out=$(pe $cmd 2>&1); code=$?
  echo "pipenv $cmd (new venv): exit=$code $(six)"
  [ $code -ne 0 ] && printf '%s\n' "$out" | tail -12 | sed 's/^/  | /' | cut -c1-300
done
cp Pipfile.lock ../Pipfile.lock.scanned-$PV
out=$(pe requirements --hash 2>&1); echo "pipenv requirements --hash: exit=$?"; printf '%s\n' "$out" | grep -i six | cut -c1-240
out=$(sp . apply --check); echo "apply --check: exit=$?"
out=$(sp . vex --product pkg:generic/app@1); echo "vex: exit=$? $(printf '%s\n' "$out" | grep -c not_affected) not_affected"
out=$(sp . rollback --yes); echo "rollback: exit=$?"; printf '%s\n' "$out" | sed 's/^/  | /' | cut -c1-600
cmp -s Pipfile.lock ../Pipfile.lock.before-$PV && echo "Pipfile.lock restored byte for byte" || { echo "Pipfile.lock differs:"; diff ../Pipfile.lock.before-$PV Pipfile.lock | head -20; }
aside; pe sync >/dev/null 2>&1; echo "sync after the undo (new venv): exit=$? $(six)"
git status --short | head
