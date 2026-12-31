#!/bin/bash
# usage: uvsbom.sh <new work dir> <cli> <port> <hosted|vendored>
# The same question for uv: what `uv export --format cyclonedx1.5` says of a pinned package.
# `../pypi/pyapi.py <port> <log> <idna wheel> idna 3.6 idna/core.py` running (PYAPI_REF=1 spares the download).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4
export NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
mkdir "$W/proj"; cd "$W/proj"; git init -q .
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6", "six==1.16.0"]\n' > pyproject.toml
uv lock -q && uv sync -q || { echo "uv lock failed"; exit 1; }
printf '.venv/\n' > .gitignore; git add -A; git -c user.name=t -c user.email=t@example.invalid commit -qm base
comp() { uv export -q --no-emit-project --format cyclonedx1.5 -o "$W/sbom-$1.json" > "$W/export-$1.log" 2>&1; echo "  [$1] uv export --format cyclonedx1.5: exit $?; $(python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('no document:', open(sys.argv[2]).read()[:200].replace(chr(10),' ')); sys.exit()
for c in e.get('components',[]):
    if c.get('name')=='idna': print('idna version=%r purl=%r refs=%s' % (c.get('version'), (c.get('purl') or '')[:120], [r.get('type') for r in c.get('externalReferences',[])]))" "$W/sbom-$1.json" "$W/export-$1.log")"; }
echo "== uv $(uv --version | cut -d' ' -f2), $MODE"
comp before
sp scan --mode $MODE --yes --json $API > "$W/scan.json" 2> "$W/scan.err"; echo "  scan --mode $MODE: exit $?; $(python3 -c "
import json,sys; e=json.load(open(sys.argv[1])); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})" "$W/scan.json"); uv.lock idna: $(grep -A3 '^name = "idna"' uv.lock | tr '\n' ' ' | sed 's|[0-9a-f]\{40,\}|<hex>|g' | cut -c1-200)"
uv lock --check -q > /dev/null 2>&1; echo "  uv lock --check: exit $?"
comp after
