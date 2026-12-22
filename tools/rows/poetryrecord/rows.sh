#!/bin/bash
# rows.sh <cli> <work-dir> <requires-python after the bump> [order ...]:
# Poetry's `poetry env use` record (envs.toml) against a `requires-python`
# the project raised since. A venv per Python version is made in the row's
# order while the project says `>=3.9`; the record names the one used last.
# The project then raises `requires-python` (pyproject.toml alone changes).
# Agent mode reads the recorded env. What does Poetry do with a record whose
# Python the project no longer allows? An order is the Python versions in
# creation order (`3.13,3.11`). Poetry through `uvx` (POETRY=<spec> picks a
# release; default the newest).
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); REQ=$3; shift 3
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
export UV_CACHE_DIR=${UV_CACHE_DIR:-$HOME/.cache/uv} UV_PYTHON_INSTALL_DIR=${UV_PYTHON_INSTALL_DIR:-$HOME/.local/share/uv/python}
export HOME=$W/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 POETRY_VIRTUALENVS_IN_PROJECT=false
unset VIRTUAL_ENV CONDA_PREFIX
POETRY="uvx -q ${POETRY:-poetry}"; mkdir -p "$HOME"
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
for order in "$@"; do
  d="$W/proj"; rm -rf "$d" "$HOME/.cache/pypoetry/virtualenvs"
  mkdir "$d"; cd "$d"
  pp() { printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = "%s"\ndependencies = ["%s==%s"]\n\n[tool.poetry]\npackage-mode = false\n' "$1" "$PKG" "$VER" > pyproject.toml; }
  pp ">=3.9"
  for v in $(printf '%s' "$order" | tr ',' ' '); do
    $POETRY env use -q "python$v" > "$d/../venv-$v.out" 2>&1 && $POETRY install -q --no-root >> "$d/../venv-$v.out" 2>&1 || { echo "[$order] venv $v failed: $(tail -2 "$d/../venv-$v.out" | tr '\n' ' ')"; continue 2; }
  done
  pp "$REQ"
  root=$($POETRY config virtualenvs.path 2>/dev/null | tail -1)
  rec=$(grep -o 'minor = "[0-9.]*"' "$root/envs.toml" 2>/dev/null | head -1)
  first=$(printf '%s' "$order" | cut -d, -f1)
  copy() { ls "$root"/rowapp-*-py"$1"/lib/python*/site-packages/$MEMBER 2>/dev/null; }
  python3 "$HERE/../stage.py" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$MEMBER=$(copy "$first")=\n# socket-patched\n" > /dev/null
  out=$("$BIN" apply --offline 2>&1); ac=$?; printf '%s\n' "$out" > apply.out
  chk=$("$BIN" apply --check --offline 2>&1); cc=$?
  vout=$("$BIN" vex --product pkg:generic/demo --output "$d/vex.json" 2>&1); vc=$?
  st=$([ -f "$d/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  copies=$(for v in $(printf '%s' "$order" | tr ',' ' '); do printf '%s: %s  ' "$v" "$(state "$(copy "$v")")"; done)
  loads=$($POETRY run python -c "import $PKG,os,sys; print('%d.%d' % sys.version_info[:2], os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$MEMBER'))" 2> "$d/../run.err" | tail -1); rc=$?
  if [ -n "$loads" ]; then ls="python ${loads%% *}: $(state "${loads#* }")"; else ls="nothing: $(grep -v '^$' "$d/../run.err" | head -2 | tr '\n' ' ' | cut -c1-200)"; fi
  printf '[%-10s requires-python %s, record %s] in creation order: %s| apply exit %s | apply --check exit %s | vex exit %s  %s\n' "$order" "$REQ" "${rec:-none}" "$copies" "$ac" "$cc" "$vc" "$st"
  printf '           poetry run then loads %s | record now %s | apply --check after poetry ran: exit %s\n' "$ls" "$(grep -o 'minor = "[0-9.]*"' "$root/envs.toml" 2>/dev/null | head -1)" "$("$BIN" apply --check --offline >/dev/null 2>&1; echo $?)"
done
