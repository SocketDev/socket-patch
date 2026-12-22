#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: a PDM project (PDM 2.29.7 through uvx)
# with its own in-project .venv, run inside another activated venv
# (VIRTUAL_ENV) that also holds the release. PDM reuses the activated venv
# unless a saved interpreter says otherwise or PDM_IGNORE_ACTIVE_VENV is set.
# A row is <saved|nosaved>[+ignore][+empty]:
#   saved    .pdm-python names the project's .venv
#   nosaved  .pdm-python removed (a fresh clone)
#   +ignore  PDM_IGNORE_ACTIVE_VENV=1 for both tools
#   +empty   PDM_IGNORE_ACTIVE_VENV= (set, empty) for both tools
# Per row: `apply --offline`, which copy changed, `apply --check`, `vex`, and
# only then what `pdm run` loads (PDM saves its pick on its first command).
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; FILE=${FILE:-itsdangerous/encoding.py}
[ $# -gt 0 ] || set -- saved saved+ignore nosaved nosaved+ignore nosaved+empty
export HOME=$W/home PDM_CHECK_UPDATE=0 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
unset VIRTUAL_ENV CONDA_PREFIX PDM_IGNORE_ACTIVE_VENV
PDM="uvx -q pdm==2.29.7"; mkdir -p "$HOME"
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  n=$((n+1)); d="$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_')"; act="$d-active"
  mkdir "$d" || { echo "[$spec] $d exists"; continue; }; cd "$d"
  printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n\n[tool.pdm]\ndistribution = false\n' "$PKG" "$VER" > pyproject.toml
  $PDM install >/dev/null 2>&1 || { echo "[$spec] pdm install failed"; continue; }
  uv venv -q "$act" && uv pip install -q --python "$act/bin/python" "$PKG==$VER" || { echo "[$spec] active venv failed"; continue; }
  case "$spec" in nosaved*) rm -f .pdm-python;; esac
  own=$(ls "$d"/.venv/lib/python*/site-packages/$FILE); other=$(ls "$act"/lib/python*/site-packages/$FILE)
  python3 "$STAGE" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$FILE=$own=\n# socket-patched\n" > /dev/null
  both() { case "$spec" in *+ignore*) env VIRTUAL_ENV="$act" PDM_IGNORE_ACTIVE_VENV=1 "$@";; *+empty*) env VIRTUAL_ENV="$act" PDM_IGNORE_ACTIVE_VENV= "$@";; *) env VIRTUAL_ENV="$act" "$@";; esac; }
  out=$(both "$BIN" apply --offline 2>&1); ac=$?; printf '%s\n' "$out" > apply.out
  chk=$(both "$BIN" apply --check --offline 2>&1); cc=$?
  vout=$(both "$BIN" vex --product pkg:generic/demo --output "$d/vex.json" 2>&1); vc=$?
  st=$([ -f "$d/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  loads=$(both $PDM run python -c "import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$FILE'))" 2>/dev/null | tail -1)
  case "$loads" in "$d/.venv/"*) lw="the project .venv";; "$act/"*) lw="the activated venv";; *) lw="$loads";; esac
  printf '[%-15s] apply exit %s | project .venv: %-8s | activated venv: %-8s | apply --check exit %s | vex exit %s  %s | pdm run loads %s: %s | apply --check after pdm ran: exit %s\n' \
    "$spec" "$ac" "$(state "$own")" "$(state "$other")" "$cc" "$vc" "$st" "$lw" "$(state "$loads")" "$(both "$BIN" apply --check --offline >/dev/null 2>&1; echo $?)"
done
