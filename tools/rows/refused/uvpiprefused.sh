#!/bin/bash
# uvpiprefused.sh <cli> <work> <api-url> offline|online: #3103's pip row
# under `uv pip`, in a virtualenv made by `uv venv` (it holds no pip). A
# hash-pinned requirements.txt (six 1.16.0), a hosted pin, the patched
# build installed, the undo, then the advisory's `uv pip` command verbatim.
# Needs ../pypi/pyapi.py on <api-url> (six 1.16.0, member six.py).
set -u
BIN=$1; W=$2; API=$3; ROW=$4; H=8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost UV_NO_PROGRESS=1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=$API SOCKET_PROXY_URL=$API SOCKET_PATCH_SERVER_URL=$API SOCKET_API_TOKEN=sktsec_SECRETAPITOKEN SOCKET_ORG_SLUG=o "$BIN" "$@" 2>&1 | grep -v 'does not look like a Socket API token\|Got: '; }
state() { echo "   six.py: $(grep -c 'socket-patched' .venv/lib/python3*/site-packages/six.py 2>/dev/null) patched line(s) | uv pip freeze: $(uv pip freeze 2>/dev/null | tr '\n' ' ' | cut -c1-120)"; }
u() { echo "\$ $*"; "$@" 2>&1 | grep -v 'UV_NATIVE_TLS' | tail -2 | cut -c1-200; state; }
P=$W/uvpip-$ROW; rm -rf "$P"; mkdir -p "$P"; cd "$P"; git init -q .
printf 'six==1.16.0 \\\n    --hash=sha256:%s\n' $H > requirements.txt; printf '.venv\n' > .gitignore
uv venv -q .venv 2>&1 | grep -v UV_NATIVE_TLS; ls .venv/bin | grep -c '^pip' | sed 's/^/   pip scripts in the venv: /'
u uv pip install -r requirements.txt
git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
echo '$ socket-patch scan --mode hosted --yes'; sp scan --mode hosted --yes | grep -E 'Switched|^  [12]\.|rror' | cut -c1-200
u uv pip install -r requirements.txt
case "$ROW" in
offline)
  echo '$ socket-patch rollback --offline --yes'; OUT=$(sp rollback --offline --yes); echo "$OUT" | cut -c1-600
  FILES=$(echo "$OUT" | sed -n 's/.*`git checkout -- \([^`]*\)`.*/\1/p' | head -1)
  echo "\$ git checkout -- $FILES"; git checkout -- $FILES
  u uv pip install -r requirements.txt
  u uv pip sync requirements.txt
  echo '$ socket-patch list'; sp list | head -1 ;;
online)
  echo '$ socket-patch rollback --yes'; sp rollback --yes | cut -c1-1300; echo "   git status: $(git status --short | tr '\n' ';')"
  u uv pip install -r requirements.txt
  echo '$ uv pip uninstall six && uv pip install -r requirements.txt   (the advisory)'; uv pip uninstall six 2>&1 | grep -v UV_NATIVE_TLS | tail -1; uv pip install -r requirements.txt 2>&1 | grep -v UV_NATIVE_TLS | tail -1; state ;;
esac
