#!/bin/bash
# saved.sh <cli> <work-dir> <requires-python after the bump> [order ...]: the
# rows of pyver.sh with the saved interpreter kept. A venv per Python version
# is made while the project says `requires-python = ">=3.9"`; `.pdm-python`
# names the one made last. The project then raises `requires-python` (the
# pyproject.toml alone changes, as a pull brings it; no PDM command runs), so
# the saved interpreter may no longer satisfy it. PDM then drops the saved
# path on its next command and reuses another venv, or makes one. Which does
# agent mode read before that command? An order is the Python versions in
# creation order (`3.13,3.11`). One project path for every order.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); REQ=$3; shift 3
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
export UV_CACHE_DIR=${UV_CACHE_DIR:-$HOME/.cache/uv} UV_PYTHON_INSTALL_DIR=${UV_PYTHON_INSTALL_DIR:-$HOME/.local/share/uv/python}
export HOME=$W/home PDM_CHECK_UPDATE=0 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
unset VIRTUAL_ENV CONDA_PREFIX
PDM="uvx -q pdm==2.29.7"; mkdir -p "$HOME"
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
for order in "$@"; do
  d="$W/proj"; rm -rf "$d" "$HOME/.local/share/pdm/venvs/proj-"*
  mkdir "$d"; cd "$d"
  pp() { printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = "%s"\ndependencies = ["%s==%s"]\n\n[tool.pdm]\ndistribution = false\n' "$1" "$PKG" "$VER" > pyproject.toml; }
  pp ">=3.9"
  $PDM config --local venv.in_project false >/dev/null 2>&1
  for v in $(printf '%s' "$order" | tr ',' ' '); do
    $PDM venv create "$v" > "$d/../venv-$v.out" 2>&1 && $PDM use --venv "$v" >> "$d/../venv-$v.out" 2>&1 && $PDM install >> "$d/../venv-$v.out" 2>&1 || { echo "[$order] venv $v failed: $(tail -2 "$d/../venv-$v.out" | tr '\n' ' ')"; continue 2; }
    sleep 1.1
  done
  pp "$REQ"
  saved=$(cat .pdm-python 2>/dev/null); saved=${saved%/bin/*}; saved=${saved##*-}
  loc=$($PDM config venv.location 2>/dev/null | tail -1)
  # `pdm config` is a PDM command, but reads no interpreter: the saved path stays.
  [ "$(cat .pdm-python 2>/dev/null | sed 's|/bin/.*||; s|.*-||')" = "$saved" ] || echo "[$order] the saved interpreter changed before the row"
  first=$(printf '%s' "$order" | cut -d, -f1)
  copy() { ls "$loc"/proj-*-"$1"/lib/python*/site-packages/$MEMBER 2>/dev/null; }
  python3 "$HERE/../stage.py" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$MEMBER=$(copy "$first")=\n# socket-patched\n" > /dev/null
  out=$("$BIN" apply --offline 2>&1); ac=$?; printf '%s\n' "$out" > apply.out
  chk=$("$BIN" apply --check --offline 2>&1); cc=$?
  vout=$("$BIN" vex --product pkg:generic/demo --output "$d/vex.json" 2>&1); vc=$?
  st=$([ -f "$d/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  copies=$(for v in $(printf '%s' "$order" | tr ',' ' '); do printf '%s: %s  ' "$v" "$(state "$(copy "$v")")"; done)
  uses=$($PDM run python -c "import sys; print(sys.prefix)" 2> "$d/../run.err" | tail -1)
  loads=$($PDM run python -c "import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$MEMBER'))" 2>/dev/null | tail -1)
  [ -n "$loads" ] && ls=$(state "$loads") || ls="nothing (the package is not installed there)"
  now=$(cat .pdm-python 2>/dev/null); now=${now%/bin/*}; now=${now##*-}
  printf '[%-10s requires-python %s, saved %s] in creation order: %s| apply exit %s | apply --check exit %s | vex exit %s  %s\n' "$order" "$REQ" "$saved" "$copies" "$ac" "$cc" "$vc" "$st"
  printf '           pdm run then uses %s (now saved: %s): %s | pdm said: %s | apply --check after pdm ran: exit %s\n' "${uses##*-}" "$now" "$ls" "$(grep -o "saved Python interpreter[^.]*\.\|is reused\|creating a virtualenv[^.]*" "$d/../run.err" | head -2 | tr '\n' ' ')" "$("$BIN" apply --check --offline >/dev/null 2>&1; echo $?)"
done
