#!/bin/bash
# toolrefused.sh <cli> <work> <api-url> poetry|pdm|pipenv offline|online:
# #3103's row for the lock tools its pip and Bundler rows left out. A
# project locked and installed by the real tool (six 1.16.0), a hosted pin,
# the patched build installed, then the undo. offline: the refused undo and
# its printed remedy verbatim, then the tool's own install. online: the
# control. Needs ../pypi/pyapi.py on <api-url> (six 1.16.0, member six.py).
# PDM's loopback download runs without the proxy variables (entry 11-29 23Z).
set -u
BIN=$1; W=$2; API=$3; TOOL=$4; ROW=$5
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1 PATH=$HOME/.local/bin:$PATH
export POETRY_VIRTUALENVS_IN_PROJECT=true PDM_CHECK_UPDATE=0 PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=$API SOCKET_PROXY_URL=$API SOCKET_PATCH_SERVER_URL=$API SOCKET_API_TOKEN=sktsec_SECRETAPITOKEN SOCKET_ORG_SLUG=o "$BIN" "$@" 2>&1 | grep -v 'does not look like a Socket API token\|Got: '; }
noproxy() { env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy -u ALL_PROXY -u all_proxy "$@"; }
state() { echo "   six.py: $(grep -c 'socket-patched' .venv/lib/python3*/site-packages/six.py 2>/dev/null) patched line(s)"; }
case $TOOL in
  poetry) LOCK="poetry lock"; INSTALL="poetry install"; SYNC="poetry sync"; EXTRA='[tool.poetry]\npackage-mode = false\n' ;;
  pdm)    LOCK="pdm lock"; INSTALL="pdm install"; SYNC="pdm sync"; EXTRA='[tool.pdm]\ndistribution = false\n' ;;
  pipenv) LOCK="pipenv lock"; INSTALL="pipenv install --deploy"; SYNC="pipenv sync"; EXTRA='' ;;
esac
P=$W/$TOOL-$ROW; rm -rf "$P"; mkdir -p "$P"; cd "$P"; git init -q .
if [ $TOOL = pipenv ]; then
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "%s"\n' "$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')" > Pipfile
else
  printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["six==1.16.0"]\n\n%b' "$EXTRA" > pyproject.toml
fi
printf '.venv\n.pdm-python\n' > .gitignore
$LOCK 2>&1 | tail -1 | cut -c1-120; $INSTALL 2>&1 | tail -1 | cut -c1-120; state
git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
echo '$ socket-patch scan --mode hosted --yes'; sp scan --mode hosted --yes | grep -E 'Switched|^  [12]\.|rror' | cut -c1-200; echo "   git status: $(git status --short | tr '\n' ';')"
if [ $TOOL = pipenv ]; then  # a plain install keeps the upstream build (#2302): a new venv
  echo '$ rm -rf .venv && pipenv sync'; rm -rf .venv; noproxy pipenv sync 2>&1 | grep -v '^$' | tail -1 | cut -c1-200; state
else
  echo "\$ $INSTALL"; noproxy $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state
fi
case "$ROW" in
offline)
  echo '$ socket-patch rollback --offline --yes'; OUT=$(sp rollback --offline --yes); echo "$OUT" | cut -c1-600
  FILES=$(echo "$OUT" | sed -n 's/.*`git checkout -- \([^`]*\)`.*/\1/p' | head -1)   # the printed remedy, verbatim
  echo "\$ git checkout -- $FILES && $INSTALL"; git checkout -- $FILES && $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state; echo "   git status: $(git status --short | tr '\n' ';')"
  echo "\$ $SYNC"; $SYNC 2>&1 | grep -v '^$' | tail -1 | cut -c1-200; state
  echo '$ socket-patch list'; sp list | head -2
  echo '$ socket-patch vex'; sp vex 2>&1 | tail -2 | cut -c1-300
  echo '$ socket-patch rollback --yes   (a second try, online)'; sp rollback --yes | tail -1 | cut -c1-200 ;;
online)
  echo '$ socket-patch rollback --yes'; sp rollback --yes | cut -c1-1200; echo "   git status: $(git status --short | tr '\n' ';')"; state
  echo "\$ $INSTALL"; $INSTALL 2>&1 | grep -v '^$' | tail -2 | cut -c1-200; state ;;
esac
