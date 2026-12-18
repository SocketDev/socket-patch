#!/bin/bash
# rows.sh <work-dir> <cli>: one PyPI release the registry spells unlike the
# locks (certifi 2015.04.28, locked as 2015.4.28) through Poetry, PDM, uv,
# pylock.toml and requirements.txt, hosted and vendored, against pyapi.py.
# Needs poetry, uv (PDM runs as `uvx pdm==2.29.7`), git, curl and PyPI.
# PORT (default 8765) is the stand-in's port; RECORD (default 2015.04.28) is
# the spelling of the patch record. Prints one line per row.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8765}; RECORD=${RECORD:-2015.04.28}
WHEEL=certifi-2015.04.28-py2.py3-none-any.whl
cd "$W"
[ -f $WHEEL ] || curl -sSO https://files.pythonhosted.org/packages/86/35/9758a67004a266047c779ae40a3d937869bfc6fc3422f6c606b8afbc9d23/$WHEEL
python3 "$HERE/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" certifi $RECORD certifi/core.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["certifi==2015.04.28"]\n%s' "$1" > pyproject.toml; }
mk() { rm -rf "fresh-$1"; mkdir "fresh-$1"; cd "fresh-$1"; git init -q .; }
if [ ! -d fresh-rq ]; then
  (mk po; export POETRY_VIRTUALENVS_IN_PROJECT=true; pyproject $'\n[tool.poetry]\npackage-mode = false\n'; poetry lock -q; poetry install -q --no-root)
  (mk pd; pyproject ''; uvx pdm==2.29.7 lock -q; uvx pdm==2.29.7 install -q; rm -rf .pdm-python demo.egg-info) 2>/dev/null
  (mk uv; pyproject ''; uv lock -q; uv sync -q)
  (mk pl; pyproject ''; uv export -q --format pylock.toml -o pylock.toml --no-emit-project; rm -f uv.lock; uv venv -q .venv; uv pip sync -q --python .venv/bin/python pylock.toml)
  (mk rq; printf 'certifi==2015.4.28\n' > requirements.txt; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt)
fi
for fx in po pd uv pl rq; do for mode in hosted vendored; do
  d=r-$fx-$mode; rm -rf $d; cp -a fresh-$fx $d
  out=$(sp $d scan --mode $mode --yes); code=$?
  changed=$(cd $d && for f in poetry.lock pdm.lock uv.lock pylock.toml requirements.txt; do [ -f $f ] && ! cmp -s $f ../fresh-$fx/$f && printf '%s ' $f; done)
  why=$(printf '%s\n' "$out" | grep -m1 '^Warning: \|^Error: \|could not attribute' | cut -c1-150)
  echo "$fx $mode: exit=$code changed=[${changed% }] ${why}"
done; done
# The state vendored uv reaches: the tool's install, then vex and each undo.
if [ -d r-uv-vendored/.socket ]; then
  (cd r-uv-vendored && rm -rf .venv && uv sync -q --locked; echo "uv sync --locked: exit=$? $(tail -1 .venv/lib/python*/site-packages/certifi/core.py)")
  out=$(sp r-uv-vendored vex); echo "uv vendored, vex: exit=$? $(printf '%s\n' "$out" | grep -m1 '^Error' | cut -c1-120)"
  for undo in "vendor --revert --yes" "rollback --yes" "remove pkg:pypi/certifi@$RECORD --yes"; do
    d=u-uv; rm -rf $d; cp -a r-uv-vendored $d; sp $d $undo >/dev/null; code=$?
    echo "uv vendored, $undo: exit=$code $(cmp -s fresh-uv/pyproject.toml $d/pyproject.toml && echo 'pyproject restored') $(diff fresh-uv/uv.lock $d/uv.lock | grep -c '^>') uv.lock line(s) differ"
  done
fi
