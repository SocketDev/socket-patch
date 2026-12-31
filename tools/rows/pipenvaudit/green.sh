#!/bin/bash
# usage: [PV=2027.0.0] green.sh <new work dir> <cli> <port> <hosted|vendored>
# The lock audit as a CI gate that is green before the scan: a Pipfile with six 1.16.0 alone (no advisory).
# `../pypi/pyapi.py <port> <log> <six 1.16.0 wheel> six 1.16.0 six.py` running. The gate in a fresh clone
# before the scan, after it, and after the undo.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/proj; mkdir -p "$d"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > "$W/make.log" 2>&1 || { echo "pipenv lock failed"; exit 1; }
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
gate() { # gate <label>
  local c="$W/clone-$1"; git clone -q "$d" "$c"; ( cd "$c"; pe sync > "$W/sync-$1.log" 2>&1; s=$?
    [ -n "${PREAUDIT:-}" ] && .venv/bin/python -m pip install -q 'pip-audit>=2.7.0' > /dev/null 2>&1
    pe audit --locked > "$W/audit-$1.log" 2>&1 < /dev/null; a=$?
    echo "  [$1] fresh clone: pipenv sync exit $s ($(tail -1 .venv/lib/python*/site-packages/six.py | grep -q socket-patched && echo patched || echo upstream)); pipenv audit --locked exit $a: $(grep -i -E 'Cannot|No known|Found|Error' "$W/audit-$1.log" | tail -1 | tr -s ' ' | cut -c1-200)" ); }
echo "== Pipenv $PV, $MODE, six 1.16.0 alone"
gate before
sp scan --mode $MODE --yes $API > "$W/scan.out" 2> "$W/scan.err"; echo "  scan --mode $MODE: exit $?; last line: $(grep -v '^$' "$W/scan.out" | tail -1 | cut -c1-160)"
$G add -A; $G commit -qm pinned
gate after
if [ $MODE = vendored ]; then sp vendor --revert --yes $API > "$W/undo.out" 2>&1; else sp rollback --yes $API > "$W/undo.out" 2>&1; fi; echo "  the undo: exit $?"
$G add -A; $G commit -qm undone --allow-empty
gate undone
