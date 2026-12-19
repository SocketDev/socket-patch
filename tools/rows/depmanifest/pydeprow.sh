#!/bin/bash
# usage: pydeprow.sh <work-dir> <cli> [fixture...]     fixtures: uv po rq rh (default: all)
#   env: PORT (default 8790), REQ (default sniffio==1.3.1: the Requires-Dist the patched wheel adds)
# A patch of idna 3.6 whose wheel METADATA adds a Requires-Dist and whose idna/core.py imports it, against
# ../pypi/pyapi.py (PYAPI_REQUIRES, PYAPI_MARKER), through uv, Poetry and two requirements.txt files (a plain pin,
# and a hashed one installed with --require-hashes). Each fixture, hosted and vendored: the scan, the tool's
# own install of the written files into an empty environment, `import idna`, then the undo and its install.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; shift 2; FX=${*:-uv po rq rh}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8790}; REQ=${REQ:-sniffio==1.3.1}; MOD=${REQ%%=*}
WHEEL=idna-3.6-py3-none-any.whl
cd "$W"; [ -f $WHEEL ] || pip download --no-deps -q idna==3.6 -d .
PYAPI_REQUIRES="$REQ" PYAPI_MARKER=$'\nimport '"$MOD"$'  # socket-patched\n' python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" idna 3.6 idna/core.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1.5
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6"]\n%s' "$1" > pyproject.toml; }
mk() { rm -rf "fresh-$1"; mkdir "fresh-$1"; cd "fresh-$1"; git init -q .; }
[ -d fresh-po ] || (mk po; export POETRY_VIRTUALENVS_IN_PROJECT=true; pyproject $'\n[tool.poetry]\npackage-mode = false\n'; poetry lock -q; poetry install -q --no-root)
[ -d fresh-uv ] || (mk uv; pyproject ''; uv lock -q; uv sync -q)
[ -d fresh-rq ] || (mk rq; printf 'idna==3.6\n' > requirements.txt; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt)
[ -d fresh-rh ] || (mk rh; printf 'idna==3.6\n' > requirements.in; uv pip compile -q --generate-hashes requirements.in -o requirements.txt; rm requirements.in; uv venv -q .venv; uv pip install -q --python .venv/bin/python --require-hashes -r requirements.txt)
# install <dir> <fixture>: the tool's own install of the files as written, into an empty environment.
install() { (cd $1 && rm -rf .venv && case $2 in
    uv) uv sync -q --locked 2>&1 | tail -3; echo "uv sync --locked: exit=${PIPESTATUS[0]}" ;;
    po) POETRY_VIRTUALENVS_IN_PROJECT=true poetry install -q --no-root 2>&1 | tail -3; echo "poetry install: exit=${PIPESTATUS[0]}" ;;
    rq) uv venv -q --seed .venv; .venv/bin/python -m pip install -q --disable-pip-version-check -r requirements.txt 2>&1 | tail -3; echo "pip install -r: exit=${PIPESTATUS[0]}" ;;
    rh) uv venv -q --seed .venv; .venv/bin/python -m pip install -q --disable-pip-version-check --require-hashes -r requirements.txt 2>&1 | tail -3; echo "pip install --require-hashes -r: exit=${PIPESTATUS[0]}" ;;
  esac | sed 's/^/    /' | cut -c1-260
  if [ -x .venv/bin/python ]; then echo "    import idna: $(.venv/bin/python -c 'import idna; print("loads")' 2>&1 | tail -1 | cut -c1-90); $MOD installed: $(ls -d .venv/lib/python*/site-packages/$MOD 2>/dev/null | wc -l); patched: $(grep -c 'socket-patched' .venv/lib/python*/site-packages/idna/core.py 2>/dev/null)"; fi); }
for fx in $FX; do for mode in hosted vendored; do
  d=r-$fx-$mode; rm -rf $d; cp -a fresh-$fx $d
  out=$(sp $d scan --mode $mode --yes --json); code=$?
  changed=$(cd $d && for f in pyproject.toml poetry.lock uv.lock requirements.txt; do [ -f $f ] && ! cmp -s $f ../fresh-$fx/$f && printf '%s ' $f; done)
  echo "== $fx $mode: scan exit=$code changed=[${changed% }] $(printf '%s' "$out" | python3 -c "
import json,sys
try: e=json.load(sys.stdin)
except Exception as x: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored'): print('   ', ev.get('action'), ev.get('errorCode'), (ev.get('error') or ev.get('reason') or '')[:300])
for w in e.get('warnings',[]) or []: print('    W', w.get('code'), (w.get('detail') or '')[:300])
")"
  install $d $fx
  if [ $mode = hosted ]; then out=$(sp $d vex); echo "    vex: exit=$? $(printf '%s\n' "$out" | grep -m2 -i 'omitting\|^Error\|statement' | cut -c1-200 | tr '\n' ' ')"; else out=$(sp $d vendor --check); echo "    vendor --check: exit=$?"; fi
  if [ $mode = hosted ]; then sp $d rollback --yes > $d.undo 2>&1; else sp $d vendor --revert --yes > $d.undo 2>&1; fi; code=$?
  echo "    undo: exit=$code $(cd $d && for f in pyproject.toml poetry.lock uv.lock requirements.txt; do [ -f $f ] && { cmp -s $f ../fresh-$fx/$f && printf '%s restored; ' $f || printf '%s DIFFERS; ' $f; }; done)"
done; done
