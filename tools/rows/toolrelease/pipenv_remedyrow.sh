#!/bin/bash
# PV=<release> pipenv_remedyrow.sh <work> <cli> <port>: the two reinstall remedies the Pipenv warnings print, run with Pipenv $PV
# in both directions: after a hosted scan (the upstream six installed) and after the undo (the patched one).
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2026.14.4}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" >/dev/null 2>&1; }
six() { tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40; }
for remedy in uninstall rm; do
  APP=$W/remedy-$remedy-$PV-$$; mkdir -p "$APP"; cd "$APP"; git init -q .
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
  pe lock >/dev/null 2>&1; pe sync >/dev/null 2>&1; cp Pipfile Pipfile.before
  run() { if [ $remedy = uninstall ]; then pe run pip uninstall -y six >/dev/null 2>&1 && pe sync >/dev/null 2>&1
          else pe --rm >/dev/null 2>&1 && pe sync >/dev/null 2>&1; fi; }
  sp scan --mode hosted --yes; echo "$remedy: scan exit=$? installed: $(six)"
  pe sync >/dev/null 2>&1; echo "$remedy: plain sync exit=$? installed: $(six)"
  run; echo "$remedy: the remedy exit=$? installed: $(six)"
  sp rollback --yes; echo "$remedy: rollback exit=$? installed: $(six)"
  pe sync >/dev/null 2>&1; echo "$remedy: plain sync exit=$? installed: $(six)"
  run; echo "$remedy: the remedy exit=$? installed: $(six)"
  cmp -s Pipfile Pipfile.before && echo "$remedy: Pipfile untouched" || echo "$remedy: Pipfile CHANGED"
done
