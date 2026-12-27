#!/bin/bash
# pyrefused.sh <cli> <work> <api url> <row>: a hash-pinned requirements.txt
# (six 1.16.0, a venv made in place: a copied venv's pip runs the original's
# interpreter), a hosted pin, then the undo. Rows: offline (refused, then the
# refusal's remedy verbatim), online (the control).
set -u
BIN=$1; W=$2; API=$3; ROW=$4; H=8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=$API SOCKET_PROXY_URL=$API SOCKET_PATCH_SERVER_URL=$API "$BIN" "$@" 2>&1; }
pip() { .venv/bin/python -m pip "$@" 2>&1; }
state() { echo "   site-packages/six.py: $(grep -c 'socket-patched' .venv/lib/python3*/site-packages/six.py 2>/dev/null) patched line(s) | pip freeze: $(pip freeze | tr '\n' ' ' | cut -c1-110)"; }
P=$W/py-$ROW; rm -rf "$P"; mkdir -p "$P"; cd "$P"; git init -q .
printf 'six==1.16.0 \\\n    --hash=sha256:%s\n' $H > requirements.txt; printf '.venv\n' > .gitignore
python3 -m venv .venv; pip install -q --require-hashes -r requirements.txt | tail -1
git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
echo '$ socket-patch scan --mode hosted --yes'; sp scan --mode hosted --yes | grep -E 'Switched|  [12]\.' | cut -c1-160
echo '$ pip install --force-reinstall -r requirements.txt   (a plain install keeps the upstream build: #2302)'; pip install -q --force-reinstall -r requirements.txt | tail -1 | cut -c1-120; state
case "$ROW" in
offline)
  echo '$ socket-patch rollback --offline --yes'; sp rollback --offline --yes | cut -c1-500; echo "   exit=${PIPESTATUS[0]}"
  echo '$ git checkout -- requirements.txt && pip install -r requirements.txt'; git checkout -- requirements.txt && pip install -r requirements.txt | tail -1 | cut -c1-160; state; echo "   git status: $(git status --short | tr '\n' ';')"
  echo '$ socket-patch list'; sp list | head -2
  echo '$ socket-patch rollback --yes   (a second try, online)'; sp rollback --yes | tail -1 | cut -c1-200
  echo '$ pip uninstall -y six && pip install -r requirements.txt'; pip uninstall -q -y six | tail -1; pip install -q -r requirements.txt | tail -1; state ;;
online)
  echo '$ socket-patch rollback --yes'; sp rollback --yes | cut -c1-900; echo "   exit=${PIPESTATUS[0]}"; state ;;
esac
