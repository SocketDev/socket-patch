#!/bin/bash
# One real wheel through a uv project, pinned by a hosted scan twice: with the
# grant stating the wheel's METADATA header block (`pypiWheelMetadata`) and
# without it (the scan downloads the wheel). Prints the two scans, whether the
# files they wrote are the same bytes, and what real uv says of the result.
# usage: pyrefrow.sh <wheel file> <name> <version> <member>
# env: RM (work dir), SP_BIN, PORT (18440), PY (3.12)
set -u
wheel=$1; name=$2; version=$3; member=$4
PORT=${PORT:-18440}; PY=${PY:-3.12}; HERE=$(cd "$(dirname "$0")" && pwd)
W=$RM/py/$name; rm -rf "$W"; mkdir -p "$W/fresh"; : > "$W/ref.flag"; : > "$W/api.log"
PYAPI_ANY=1 PYAPI_REF_FILE=$W/ref.flag python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$wheel" "$name" "$version" "$member" > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
(cd "$W/fresh" && git init -q . && printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = "==%s.*"\ndependencies = ["%s==%s"]\n' "$PY" "$name" "$version" > pyproject.toml && uv lock -q --python $PY) || { echo "$name: uv lock failed"; exit 1; }
for ref in none 1; do
  d=$W/r-$ref; cp -a "$W/fresh" "$d"
  [ $ref = none ] && : > "$W/ref.flag" || printf 1 > "$W/ref.flag"
  before=$(wc -l < "$W/api.log")
  (cd "$d" && SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$SP_BIN" scan --mode hosted --yes --json \
      --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT > "$W/r-$ref.json" 2> "$W/r-$ref.err"; echo $? > "$W/r-$ref.exit")
  gets=$(tail -n +$((before + 1)) "$W/api.log" | grep -c '^GET .*\.whl$')
  python3 - "$W/r-$ref.json" "$name" "$ref" "$(cat "$W/r-$ref.exit")" "$gets" <<'PY'
import json, sys, collections
p, name, ref, code, gets = sys.argv[1:]
try: d = json.load(open(p))
except Exception as e: print(f"{name} ref={ref}: exit {code}, no JSON ({e})"); sys.exit(0)
ev = collections.Counter((e.get("action"), e.get("errorCode") or "") for e in d.get("events") or [])
w = sorted(set((x.get("code") if isinstance(x, dict) else str(x)[:50]) for x in d.get("warnings") or []))
print(f"{name} ref={ref}: exit {code}, {dict(ev)}, wheel GETs {gets}, warnings {w}")
PY
done
same=yes; for f in uv.lock pyproject.toml; do cmp -s "$W/r-none/$f" "$W/r-1/$f" || same="NO ($f)"; done
changed=$(cmp -s "$W/fresh/uv.lock" "$W/r-1/uv.lock" && echo "lock unchanged" || echo "lock changed")
echo "$name: both scans wrote the same bytes: $same; $changed; [package.metadata] lines: $(grep -c 'requires-dist\|provides-extras' "$W/r-1/uv.lock")"
(cd "$W/r-1" && uv lock -q --check --python $PY > "$W/check.out" 2>&1; echo "$name: uv lock --check: exit $? $(tail -1 "$W/check.out" | cut -c1-140)")
(cd "$W/r-1" && uv sync -q --locked --python $PY > "$W/sync.out" 2>&1; echo "$name: uv sync --locked: exit $? $(tail -1 "$W/sync.out" | cut -c1-140) installed marker: $(grep -c 'socket-patched' .venv/lib/python*/site-packages/$member 2>/dev/null)")
(cd "$W/r-1" && git status --short | grep -v '^??' | tr '\n' ' ')
