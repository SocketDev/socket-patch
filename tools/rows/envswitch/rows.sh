#!/bin/bash
# rows.sh <work-dir> <cli>: an agent-mode PyPI patch in one environment of a
# project, then `rollback` or `remove` run after the tool was pointed at
# another environment that holds the same release unpatched (#2997's rule
# outside Poetry). Rows: PDM (`pdm use --venv`, both directions), uv
# (`UV_PROJECT_ENVIRONMENT`), a plain project (`./.venv` against an activated
# venv, both directions). Needs uv, python3.12, python3.13, PyPI and
# ../stage.py; PDM runs as `uvx pdm==2.29.7` with a data directory of its own.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export XDG_DATA_HOME=$W/xdg-data; mkdir -p "$XDG_DATA_HOME"
PDM="uvx -q pdm==2.29.7"; MARK='\nSOCKET_PATCHED = True\n'
sp() { p=$1; shift; (cd "$p" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$@"); }
stage() { rm -rf "$1/.socket"; python3 "$HERE/../stage.py" "$1" "eeeeeeee-0000-4000-8000-000000000001=pkg:pypi/six@1.16.0=six.py=$2=$MARK" >/dev/null; }
state() { p=$1; shift; printf '    '; for f in "$@"; do printf '%s patched=%s  ' "$(echo "${f#$W/}" | sed 's|/lib/python3[.0-9]*/site-packages/six.py||')" "$(grep -c '^SOCKET_PATCHED' "$f")"; done
  printf 'records=%s blobs=%s\n' "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["patches"]))' "$p/.socket/manifest.json" 2>/dev/null)" "$(ls "$p/.socket/blobs" 2>/dev/null | wc -l)"; }
show() { grep -v '^$' | cut -c1-200 | sed 's/^/    /'; }
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n%s' "$1" > pyproject.toml; }

# PDM: the in-project venv (3.12) and a named venv (3.13)
P=$W/pd; rm -rf "$P" "$XDG_DATA_HOME/pdm"; mkdir -p "$P"; (cd "$P" && git init -q . && pyproject $'\n[tool.pdm]\ndistribution = false\n' && $PDM use -q -f /usr/bin/python3.12 && $PDM lock -q && $PDM install -q && $PDM venv create -q --name py313 3.13 && $PDM use -q --venv py313 && $PDM install -q) >/dev/null 2>&1
IN=$P/.venv/lib/python3.12/site-packages/six.py; OUT=$(ls "$XDG_DATA_HOME"/pdm/venvs/pd-*-py313/lib/python3.13/site-packages/six.py); cp "$IN" "$W/six.orig"
for row in "in-project py313 rollback --offline --yes" "py313 in-project rollback --offline --yes" "in-project py313 remove pkg:pypi/six@1.16.0 --offline --yes"; do
  set -- $row; from=$1; to=$2; shift 2
  cp "$W/six.orig" "$IN"; cp "$W/six.orig" "$OUT"; stage "$P" "$IN"
  (cd "$P" && $PDM use -q --venv "$from") >/dev/null 2>&1; sp "$P" "$BIN" apply --offline >/dev/null 2>&1
  (cd "$P" && $PDM use -q --venv "$to") >/dev/null 2>&1
  echo "PDM: patched under \`pdm use --venv $from\`, then \`pdm use --venv $to\` and \`socket-patch $*\`"
  sp "$P" "$BIN" "$@" 2>&1 | show; echo "    exit=${PIPESTATUS[0]}"; state "$P" "$IN" "$OUT"
done

# uv: ./.venv patched, the undo under UV_PROJECT_ENVIRONMENT
P=$W/uvp; rm -rf "$P"; mkdir -p "$P"; (cd "$P" && git init -q . && pyproject '' && uv lock -q && uv sync -q --python 3.12 && UV_PROJECT_ENVIRONMENT=.venv-ci uv sync -q --python 3.12) >/dev/null 2>&1
A=$P/.venv/lib/python3.12/site-packages/six.py; B=$P/.venv-ci/lib/python3.12/site-packages/six.py
stage "$P" "$A"; sp "$P" "$BIN" apply --offline >/dev/null 2>&1
echo "uv: ./.venv patched, then \`UV_PROJECT_ENVIRONMENT=.venv-ci socket-patch rollback --offline --yes\`"
sp "$P" env UV_PROJECT_ENVIRONMENT=.venv-ci "$BIN" rollback --offline --yes 2>&1 | show; echo "    exit=${PIPESTATUS[0]}"; state "$P" "$A" "$B"
echo "    uv run python: six patched = $(cd "$P" && uv run -q python -c 'import six; print(hasattr(six, "SOCKET_PATCHED"))')"

# plain: ./.venv patched, the undo with another venv activated; then the reverse
P=$W/plain; rm -rf "$P" "$W/other-venv"; mkdir -p "$P"; (cd "$P" && git init -q . && echo 'six==1.16.0' > requirements.txt && uv venv -q --python 3.12 .venv && uv pip install -q --python .venv/bin/python -r requirements.txt && uv venv -q --python 3.13 "$W/other-venv" && uv pip install -q --python "$W/other-venv/bin/python" six==1.16.0) >/dev/null 2>&1
A=$P/.venv/lib/python3.12/site-packages/six.py; B=$W/other-venv/lib/python3.13/site-packages/six.py
stage "$P" "$A"; sp "$P" "$BIN" apply --offline >/dev/null 2>&1
echo "plain: ./.venv patched, then \`VIRTUAL_ENV=<another venv> socket-patch rollback --offline --yes\`"
sp "$P" env VIRTUAL_ENV="$W/other-venv" "$BIN" rollback --offline --yes 2>&1 | show; echo "    exit=${PIPESTATUS[0]}"; state "$P" "$A" "$B"
cp "$W/six.orig" "$A"; rm -rf "$P/.venv.off"; mv "$P/.venv" "$P/.venv.off"; stage "$P" "$B"; sp "$P" env VIRTUAL_ENV="$W/other-venv" "$BIN" apply --offline >/dev/null 2>&1
echo "plain, the reverse: an activated venv outside the project patched (no ./.venv), then \`socket-patch rollback --offline --yes\` with nothing activated"
sp "$P" "$BIN" rollback --offline --yes 2>&1 | show; echo "    exit=${PIPESTATUS[0]}"; state "$P" "$B"
