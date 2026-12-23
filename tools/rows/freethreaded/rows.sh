#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: an agent record in a Python project whose
# environment a free-threaded CPython made (its site dir is
# lib/python3.14t/site-packages), beside the same project on the default build.
# A row is <tool>:<build>, build `t` (python3.14t) or `d` (python3.14):
#   uv        a uv project, `uv sync --python <interpreter>`
#   venv      `<interpreter> -m venv .venv`, pip, a requirements.txt
#   syssite   a copy of the interpreter holds the release; the project's .venv
#             is made with --system-site-packages and holds nothing
#   pdm       PDM, its in-project .venv
#   pdm582    PDM with python.use_venv false (__pypackages__)
#   poetry    Poetry, its venv under the cache directory
#   pipenv    Pipenv, its venv under ~/.local/share/virtualenvs
#   hatch     Hatch, its default environment
# Per row: `apply --offline`, whether the file the tool's interpreter imports
# changed, `apply --check`, `vex`. Needs uv (with 3.14 and 3.14t installed:
# `uv python install 3.14 3.14t`), poetry, python3, git, PyPI.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; FILE=${FILE:-itsdangerous/encoding.py}
UVPY=${UVPY:-$HOME/.local/share/uv/python}
PYV=${PYV:-3.14}   # the Python minor: PYV=3.15 after `uv python install 3.15 3.15t` (uv 0.14 knows 3.15)
PYT=$(ls "$UVPY"/cpython-$PYV.*+freethreaded-*/bin/python${PYV}t | tail -1)
PYD=$(ls "$UVPY"/cpython-$PYV.*/bin/python$PYV | grep -v freethreaded | tail -1)
REALPY=$(command -v python3); REALHOME=$HOME
[ $# -gt 0 ] || set -- uv:d uv:t venv:d venv:t syssite:d syssite:t pdm:d pdm:t pdm582:d pdm582:t poetry:d poetry:t pipenv:d pipenv:t hatch:d hatch:t
mkdir -p "$W/home" "$W/stub" "$W/sys/lib/python3.13/site-packages"
printf '#!/bin/sh\necho "%s"\n' "$W/sys/lib/python3.13/site-packages" > "$W/stub/python3"; chmod +x "$W/stub/python3"; cp "$W/stub/python3" "$W/stub/python"
export UV_CACHE_DIR=${UV_CACHE_DIR:-$REALHOME/.cache/uv} PIP_DISABLE_PIP_VERSION_CHECK=1 PIPENV_VERBOSITY=-1 PDM_CHECK_UPDATE=false
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  tool=${spec%%:*}; build=${spec##*:}; n=$((n+1)); d="$W/p$n-$tool-$build"; app="$d/app"
  mkdir "$d" || { echo "[$spec] $d exists"; continue; }
  case "$build" in t) PY=$PYT;; *) PY=$PYD;; esac
  mkdir -p "$app" "$d/home"; git init -q "$app"
  t() { (cd "$app" && env HOME="$d/home" "$@"); }
  sp() { env PATH="$W/stub:$PATH" HOME="$d/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$app" 2>&1; }
  q="import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$FILE'))"
  pyproject() { printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n' "$PKG" "$VER" > "$app/pyproject.toml"; }
  case "$tool" in
    uv) pyproject; t uv sync -q --python "$PY" > "$d/setup.out" 2>&1; run() { t uv run -q --frozen python -c "$q"; };;
    venv) echo "$PKG==$VER" > "$app/requirements.txt"; t "$PY" -m venv .venv > "$d/setup.out" 2>&1 && t .venv/bin/python -m pip install -q -r requirements.txt >> "$d/setup.out" 2>&1; run() { t .venv/bin/python -c "$q"; };;
    syssite) echo "$PKG==$VER" > "$app/requirements.txt"; cp -a "$(dirname "$(dirname "$PY")")" "$d/base"; rm -f "$d"/base/lib/python$PYV*/EXTERNALLY-MANAGED
      base="$d/base/bin/$(basename "$PY")"; t "$base" -m ensurepip > "$d/setup.out" 2>&1; t "$base" -m pip install -q "$PKG==$VER" >> "$d/setup.out" 2>&1
      t "$base" -m venv --system-site-packages .venv >> "$d/setup.out" 2>&1; run() { t .venv/bin/python -c "$q"; };;
    pdm|pdm582) pyproject; [ "$tool" = pdm582 ] && t uvx -q pdm==2.29.7 config --local python.use_venv false > /dev/null 2>&1
      t uvx -q pdm==2.29.7 use -q -f "$PY" > "$d/setup.out" 2>&1; t uvx -q pdm==2.29.7 install -q --no-self >> "$d/setup.out" 2>&1; rm -f "$app/.pdm-python.bak"
      run() { t uvx -q pdm==2.29.7 run python -c "$q"; };;
    poetry) printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n\n[tool.poetry]\npackage-mode = false\n' "$PKG" "$VER" > "$app/pyproject.toml"
      t poetry env use -q "$PY" > "$d/setup.out" 2>&1; t poetry install -q --no-root >> "$d/setup.out" 2>&1; run() { t poetry run python -c "$q"; };;
    pipenv) printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\n%s = "==%s"\n' "$PKG" "$VER" > "$app/Pipfile"
      t uvx -q pipenv install --python "$PY" > "$d/setup.out" 2>&1; run() { t uvx -q pipenv run python -c "$q"; };;
    hatch) printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n\n[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n\n[tool.hatch.build.targets.wheel]\npackages = ["app"]\n' "$PKG" "$VER" > "$app/pyproject.toml"; mkdir -p "$app/app"; : > "$app/app/__init__.py"
      t env HATCH_PYTHON="$PY" uvx -q hatch env create > "$d/setup.out" 2>&1; run() { t env HATCH_PYTHON="$PY" uvx -q hatch run python -c "$q"; };;
    *) echo "[$spec] unknown tool"; continue;;
  esac
  loads=$(run 2>&1 | tail -1)
  [ -f "$loads" ] || { echo "[$spec] setup failed: $(printf '%s' "$loads" | cut -c1-160)"; continue; }
  "$REALPY" "$STAGE" "$app" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$FILE=$loads=\n# socket-patched\n" > /dev/null
  out=$(sp apply --offline); ac=$?; printf '%s\n' "$out" > "$d/apply.out"
  chk=$(sp apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$d/check.out"
  vout=$(sp vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?; printf '%s\n' "$vout" > "$d/vex.out"
  st=$([ -f "$d/vex.json" ] && "$REALPY" -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  after=$(run 2>&1 | tail -1)
  printf '[%-10s] apply exit %s | the tool imports %s: %-8s | apply --check exit %s | vex exit %s  %s\n' "$spec" "$ac" "$(printf '%s' "$after" | sed -e "s|^$d/||" -e 's|/site-packages/.*|/site-packages|' -e 's|/lib/itsdangerous.*|/lib|')" "$(state "$after")" "$cc" "$vc" "$st"
done
