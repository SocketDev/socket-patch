#!/bin/bash
# MODE=hosted|vendored PV=<release> pipenv_pylockrow.sh <work> <cli> <port>: a `[pipenv] use_pylock = true` project
# (six alone) locked and synced by Pipenv $PV, a scan against ../pypi/pyapi.py, then Pipenv's installs of the
# scanned state into a new venv (which lock it reads is Pipenv's choice), and the undo.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2026.14.4}; MODE=${MODE:-hosted}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
APP=$W/pylock-$MODE-$PV-$$; mkdir -p "$APP" "$W/aside"; cd "$APP"; git init -q .
n=0; aside() { n=$((n+1)); [ -e .venv ] && mv .venv "$W/aside/pylock-venv-$PV-$$-$n"; }
six() { tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40; }
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[pipenv]\nuse_pylock = true\n' > Pipfile
pe lock >lock.log 2>&1; echo "lock: exit=$? files: $(ls Pipfile.lock pylock.toml 2>/dev/null | tr '\n' ' ')"
pe sync >sync.log 2>&1; echo "sync: exit=$? $(six)"
git add Pipfile Pipfile.lock pylock.toml; git -c user.email=a@b -c user.name=a commit -qm locked
out=$(sp scan --mode $MODE --yes); echo "scan --mode $MODE: exit=$? changed: [$(git status --porcelain | grep -v '??' | tr '\n' ' ')]"
printf '%s\n' "$out" | grep -E '^Warning|Switched|Vendored|could' | cut -c1-260 | sed 's/^/  | /'
for cmd in "install --deploy" "sync"; do aside; out=$(pe $cmd 2>&1); code=$?; echo "pipenv $cmd (new venv): exit=$code $(six)"
  [ $code -ne 0 ] && printf '%s\n' "$out" | tail -6 | sed 's/^/  | /' | cut -c1-300; done
out=$(sp vex --product pkg:generic/app@1); echo "vex: exit=$? $(printf '%s\n' "$out" | grep -c not_affected) not_affected"
out=$(sp rollback --yes); echo "rollback: exit=$? changed against the commit: [$(git status --porcelain | grep -v '??' | tr '\n' ' ')]"
printf '%s\n' "$out" | grep -E 'refus|Restored|Reverted|git checkout' | cut -c1-300 | sed 's/^/  | /'
