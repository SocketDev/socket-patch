#!/bin/bash
# rows.sh <cli> <work-dir>: a hosted pin of the --cwd project under a global
# run. Two projects, each installed by the real tool and then pinned by
# `scan --mode hosted` with no reinstall, so the installed copy is still the
# registry's: npm (has-flag@4.0.0, ../hapi.py) and pip (itsdangerous 2.2.0 in
# .venv, ../pypi/pyapi.py). Then `vex` as a project run, with --global, and
# with --global-prefix naming an empty directory; and the same three over a
# copy of the project with the install removed (a lock-only checkout).
# Needs npm, uv, python3, curl and the registries. Ports PORT, PORT+1.
set -u
SP=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); W=$(mkdir -p "$2" && cd "$2" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18470}; P2=$((PORT+1))
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
WHEEL=itsdangerous-2.2.0-py3-none-any.whl
cd "$W"; mkdir -p home empty-prefix
[ -f $WHEEL ] || curl -sSfLO https://files.pythonhosted.org/packages/04/96/92447566d16df59b2a776c0fb82dbc4d9e07cd95062562af01e408583fc4/$WHEEL
python3 "$HERE/../hapi.py" $PORT "$W/hapi.log" has-flag@4.0.0 > "$W/hapi.out" 2>&1 & PIDS=$!
python3 "$HERE/../pypi/pyapi.py" $P2 "$W/pyapi.log" "$W/$WHEEL" itsdangerous 2.2.0 itsdangerous/encoding.py > "$W/pyapi.out" 2>&1 & PIDS="$PIDS $!"
trap 'kill $PIDS 2>/dev/null' EXIT
for p in $PORT $P2; do for _ in $(seq 90); do (echo > "/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 1; done; done
sp() { port=$1; shift; HOME=$W/home "$SP" "$@" --api-url http://127.0.0.1:$port --api-token tok --org o --patch-server-url http://127.0.0.1:$port 2>&1 | grep -v 'api-token\|Got: tok'; return ${PIPESTATUS[0]}; }
statuses() { python3 - "$1" <<'PY'
import json,sys
try:
    doc=json.load(open(sys.argv[1]))
    print(",".join(sorted({s.get("status","?")+" "+s.get("impact_statement","").split(" ")[-1] for s in doc.get("statements",[])})) or "no statements")
except FileNotFoundError:
    print("no document")
PY
}
vexrows() { # vexrows <label> <dir> <port>
  for flags in "" "--global" "--global-prefix $W/empty-prefix"; do
    rm -f "$2/vex.json"; out=$(sp $3 vex --cwd "$2" --product pkg:generic/app@1 -O "$2/vex.json" $flags); c=$?
    why=$(printf '%s\n' "$out" | grep -oE '\((not_applied|package_not_found|hash_mismatch)\)' | sort -u | tr '\n' ' ')
    printf '[%-14s] vex %-22s exit %s  %s %s\n' "$1" "${flags%% /*}" "$c" "$(statuses "$2/vex.json")" "$why"
    printf '%s\n' "$out" > "$2/vex$(printf '%s' "${flags%% *}" | tr -d -).out"
  done; }
# npm
d=$W/npm; mkdir "$d" || exit 1; cd "$d"; git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n' > package.json
npm install --silent --no-audit --no-fund > install.log 2>&1
CI=1 sp $PORT scan --cwd "$d" --mode hosted --yes > scan.out 2>&1; echo "[npm           ] scan exit $?, pin: $(grep -c "127.0.0.1:$PORT" package-lock.json) line(s); installed index.js: $(head -1 node_modules/has-flag/index.js | cut -c1-30)"
vexrows npm "$d" $PORT
cp -a "$d" "$W/npm-lockonly"; mv "$W/npm-lockonly/node_modules" "$W/npm-lockonly-removed"; vexrows npm-lockonly "$W/npm-lockonly" $PORT
# pip
d=$W/pip; mkdir "$d"; cd "$d"; git init -q .
printf 'itsdangerous==2.2.0\n' > requirements.txt; uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt
sp $P2 scan --cwd "$d" --mode hosted --yes > scan.out 2>&1; echo "[pip           ] scan exit $?, pin: $(grep -c "127.0.0.1:$P2" requirements.txt) line(s); installed encoding.py patched: $(tail -1 .venv/lib/python*/site-packages/itsdangerous/encoding.py | grep -c socket-patched)"
vexrows pip "$d" $P2
cp -a "$d" "$W/pip-lockonly"; mv "$W/pip-lockonly/.venv" "$W/pip-lockonly-removed"; vexrows pip-lockonly "$W/pip-lockonly" $P2
