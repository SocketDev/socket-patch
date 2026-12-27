#!/bin/bash
# rows.sh <cli> <work>: what another origin is sent when the patch service,
# or a registry, answers a download with a redirect to it. Needs
# ../pypi/pyapi.py on 18601 (six 1.16.0, member six.py), front.py on
# 18602/18603 in front of it, and for the registry row a second front.py on
# 18612/18613 in front of https://pypi.org with FRONT_STRIP=/tok-SECRETREGISTRYTOKEN
# FRONT_PROXY=1 and the prefix `/`. FRONT_LOG and REG_LOG name their logs.
# TLS=<dir> runs the first two rows against an https front (FRONT_TLS=<dir>).
set -u
BIN=$1; W=$2; HERE=$(cd "$(dirname "$0")" && pwd); H=8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254
SCHEME=http; [ -n "${TLS:-}" ] && SCHEME=https
API=$SCHEME://127.0.0.1:${FRONT_PORT:-18602}; ARGS="--api-url $API --api-token sktsec_SECRETAPITOKEN --org o --patch-server-url $API"
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1
run() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 ${TLS:+SSL_CERT_FILE=$TLS/ca.pem} "$@" 2>&1; }
mkpip() { rm -rf "$1"; mkdir -p "$1"; cd "$1"; git init -q .; printf 'six==1.16.0 \\\n    --hash=sha256:%s\n' $H > requirements.txt; printf '.venv\n' > .gitignore
  python3 -m venv .venv; .venv/bin/python -m pip install -q --require-hashes -r requirements.txt 2>&1 | tail -1; git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base; }
row() { local log=$1 label=$2; shift 2; : > "$log"; echo "\$ $label"; "$@" | grep -E 'Vendored|Switched|Restored|rror' | head -2 | cut -c1-220; python3 "$HERE/storelog.py" "$log"; }
mkpip "$W/pip-vend";   row "$FRONT_LOG" "socket-patch scan --mode vendored --yes   (pip)" run "$BIN" scan --mode vendored --yes $ARGS
mkpip "$W/pip-hosted"; row "$FRONT_LOG" "socket-patch scan --mode hosted --yes   (pip)" run "$BIN" scan --mode hosted --yes $ARGS
[ -n "${REG_LOG:-}" ] && row "$REG_LOG" "SOCKET_PYPI_JSON_API=http://127.0.0.1:18612/tok-SECRETREGISTRYTOKEN/pypi socket-patch rollback --yes" run env SOCKET_PYPI_JSON_API=http://127.0.0.1:18612/tok-SECRETREGISTRYTOKEN/pypi "$BIN" rollback --yes $ARGS
rm -rf "$W/uv-hosted"; mkdir -p "$W/uv-hosted"; cd "$W/uv-hosted"; git init -q .
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["six==1.16.0"]\n' > pyproject.toml; uv lock -q 2>&1 | tail -1
row "$FRONT_LOG" "socket-patch scan --mode hosted --yes   (uv)" run "$BIN" scan --mode hosted --yes $ARGS
