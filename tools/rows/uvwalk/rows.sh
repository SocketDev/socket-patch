#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: an agent record in a uv workspace member
# whose walk up to the workspace root meets something uv and the walk may read
# differently. The git checkout is always the workspace root (see ../uvabove
# for a checkout at the member). Rows:
#   plain        ws/packages/app, the control
#   badmid       ws/mid/app with a ws/mid/pyproject.toml that is not TOML
#   relenv       the control with UV_PROJECT_ENVIRONMENT=.venv-ci for both tools
#   relenv+left  the same, with a .venv left from before the variable was set
#   solo-relenv  a standalone uv project, UV_PROJECT_ENVIRONMENT=.venv-ci
#   solo-relenv+left  the same with a leftover .venv
# Then `apply --offline`, which copy changed, what `uv run` in the member
# loads (or uv's error), `apply --check`, `vex`. Needs uv, python3, git, PyPI.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; FILE=${FILE:-itsdangerous/encoding.py}
[ $# -gt 0 ] || set -- plain badmid relenv relenv+left solo-relenv solo-relenv+left
mkdir -p "$W/home" "$W/stub" "$W/sys/lib/python3.13/site-packages"
printf '#!/bin/sh\necho "%s"\n' "$W/sys/lib/python3.13/site-packages" > "$W/stub/python3"; chmod +x "$W/stub/python3"; cp "$W/stub/python3" "$W/stub/python"
REALPY=$(command -v python3)
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  n=$((n+1)); d="$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_')"; ws="$d/ws"
  mkdir "$d" || { echo "[$spec] $d exists"; continue; }
  envname=.venv; case "$spec" in *relenv*) envname=.venv-ci;; esac
  uvenv() { case "$spec" in *relenv*) env UV_PROJECT_ENVIRONMENT=.venv-ci "$@";; *) env -u UV_PROJECT_ENVIRONMENT "$@";; esac; }
  sp() { p=$1; shift; uvenv env PATH="$W/stub:$PATH" HOME="$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$p" 2>&1; }
  case "$spec" in
    solo*) app="$ws"; mkdir -p "$app";;
    badmid) app="$ws/mid/app"; mkdir -p "$app"; printf '[project]\nname = "ws"\nversion = "0.1.0"\nrequires-python = ">=3.9"\n\n[tool.uv.workspace]\nmembers = ["mid/*"]\n' > "$ws/pyproject.toml";;
    *) app="$ws/packages/app"; mkdir -p "$app"; printf '[project]\nname = "ws"\nversion = "0.1.0"\nrequires-python = ">=3.9"\n\n[tool.uv.workspace]\nmembers = ["packages/*"]\n' > "$ws/pyproject.toml";;
  esac
  printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n' "$PKG" "$VER" > "$app/pyproject.toml"
  git init -q "$ws"
  case "$spec" in *+left*) (cd "$ws" && env -u UV_PROJECT_ENVIRONMENT uv lock -q && env -u UV_PROJECT_ENVIRONMENT uv sync -q --all-packages) || { echo "[$spec] leftover sync failed"; continue; };; esac
  (cd "$ws" && uvenv uv lock -q && uvenv uv sync -q --all-packages) || { echo "[$spec] uv sync failed"; continue; }
  case "$spec" in badmid) printf '[tool.ruff\nline-length = \n' > "$ws/mid/pyproject.toml";; esac
  envcopy=$(ls "$ws"/$envname/lib/python*/site-packages/$FILE 2>/dev/null || echo "$ws/$envname/none")
  leftcopy=$(ls "$ws"/.venv/lib/python*/site-packages/$FILE 2>/dev/null || echo "$ws/.venv/none")
  "$REALPY" "$STAGE" "$app" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$FILE=$envcopy=\n# socket-patched\n" > /dev/null
  loads=$(cd "$app" && uvenv uv run -q --frozen python -c "import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$FILE'))" 2>&1 | tail -1)
  out=$(sp "$app" apply --offline); ac=$?; printf '%s\n' "$out" > "$d/apply.out"
  chk=$(sp "$app" apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$d/check.out"
  vout=$(sp "$app" vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?; printf '%s\n' "$vout" > "$d/vex.out"
  st=$([ -f "$d/vex.json" ] && "$REALPY" -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  case "$loads" in "$ws/$envname/"*) lw="$envname: $(state "$loads")";; "$ws/.venv/"*) lw=".venv: $(state "$loads")";; *) lw="uv: $(printf '%s' "$loads" | cut -c1-110)";; esac
  printf '[%-16s] apply exit %s | %s: %-8s' "$spec" "$ac" "$envname" "$(state "$envcopy")"
  case "$spec" in *+left*) printf ' | leftover .venv: %-8s' "$(state "$leftcopy")";; esac
  printf ' | uv run loads %s | apply --check exit %s | vex exit %s  %s\n' "$lw" "$cc" "$vc" "$st"
done
