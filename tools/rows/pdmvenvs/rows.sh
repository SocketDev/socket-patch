#!/bin/bash
# rows.sh <cli> <work-dir> [order ...]: a PDM project (PDM 2.29.7 through uvx)
# that keeps its venvs outside the project (`venv.in_project false`), with two
# of them under `venv.location` and no saved interpreter (`.pdm-python`
# removed, as in a fresh clone at the same path). Which venv does PDM pick,
# and which does agent mode read? An order is the venv names in creation
# order, joined by a comma. Default: aaa,zzz zzz,aaa one,two two,one.
# PDM takes the first venv the directory listing gives it (hash order on
# ext4), so more names per row make a row where that is not the newest.
# Per order: the venv `pdm run` uses with no saved interpreter, then
# `apply --offline`, which copy it changed, `apply --check` and `vex`.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
[ $# -gt 0 ] || set -- aaa,zzz zzz,aaa one,two two,one
export HOME=$W/home PDM_CHECK_UPDATE=0 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
unset VIRTUAL_ENV CONDA_PREFIX
PDM="uvx -q pdm==2.29.7"; mkdir -p "$HOME"
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for order in "$@"; do
  n=$((n+1)); d="$W/p$n-$(printf '%s' "$order" | tr ',' '_')"
  # DIR=<name>: one project path for every order, so the listing order of its
  # venvs (which depends on their names alone) is the same in each row.
  if [ -n "${DIR:-}" ]; then d="$W/$DIR"; rm -rf "$d" "$HOME/.local/share/pdm/venvs/$DIR-"*; fi
  mkdir "$d" || { echo "[$order] $d exists: use a new work dir"; continue; }; cd "$d"
  printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n\n[tool.pdm]\ndistribution = false\n' "$PKG" "$VER" > pyproject.toml
  $PDM config --local venv.in_project false >/dev/null 2>&1
  for name in $(printf '%s' "$order" | tr ',' ' '); do
    $PDM venv create --name "$name" >/dev/null 2>&1 && $PDM use --venv "$name" >/dev/null 2>&1 && $PDM install >/dev/null 2>&1 || { echo "[$order] venv $name failed"; continue 2; }
    sleep 1.1
  done
  rm -f .pdm-python
  loc=$($PDM config venv.location 2>/dev/null | tail -1)
  first=$(printf '%s' "$order" | cut -d, -f1); last=$(printf '%s' "$order" | awk -F, '{print $NF}')
  copy() { ls "$loc"/"$(basename "$d")"-*-"$1"/lib/python*/site-packages/$MEMBER; }
  python3 "$HERE/../stage.py" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$MEMBER=$(copy "$first")=\n# socket-patched\n" > /dev/null
  out=$("$BIN" apply --offline 2>&1); ac=$?; printf '%s\n' "$out" > apply.out
  chk=$("$BIN" apply --check --offline 2>&1); cc=$?
  vout=$("$BIN" vex --product pkg:generic/demo --output "$d/vex.json" 2>&1); vc=$?
  st=$([ -f "$d/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  # PDM last: its first command saves the venv it picked in .pdm-python.
  uses=$($PDM run python -c "import sys; print(sys.prefix)" 2>/dev/null | tail -1)
  loads=$($PDM run python -c "import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$MEMBER'))" 2>/dev/null | tail -1)
  copies=$(for name in $(printf '%s' "$order" | tr ',' ' '); do printf '%s: %s  ' "$name" "$(state "$(copy "$name")")"; done)
  printf '[%-8s] in creation order: %s| apply exit %s | apply --check exit %s | vex exit %s  %s\n' "$order" "$copies" "$ac" "$cc" "$vc" "$st"
  printf '           venvs: %s | pdm run with no saved interpreter uses %s: %s | apply --check after pdm ran: exit %s\n' "$(ls "$loc" | grep "^$(basename "$d")-" | sed 's/.*-//' | tr '\n' ' ')" "${uses##*-}" "$(state "$loads")" "$("$BIN" apply --check --offline >/dev/null 2>&1; echo $?)"
done
