#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: an agent record in a uv workspace member,
# with the git checkout at the workspace root or at the member (a submodule, or
# a repository cloned into a `members` directory). uv syncs every member into
# the workspace root's `.venv`; the rows differ only in where `.git` is, in
# whether the member also holds a `.venv` of its own (a leftover), and in
# whether the interpreter on PATH holds the release. The interpreter is a
# stand-in: a `python3` that answers the site query with one directory outside
# any venv, so no run can write this machine's own Python.
# A row is <git>[+own][+sys]:
#   outer      the checkout is the workspace root (the control)
#   member     `git init` in the member
#   submodule  the workspace root is a checkout and the member a real submodule
#   none       no checkout anywhere
#   unrelated  `git init` in a standalone uv project (its own uv.lock and
#              .venv) below a pyproject.toml that declares no workspace: the
#              layout a fix must keep working
# Default: outer outer+own member member+own member+sys member+own+sys
#          submodule+own none+own unrelated+sys.
# Then `apply --offline`, which copy it changed, what `uv run` in the member
# loads, `apply --check` and `vex`. Needs uv, python3, git, PyPI.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
[ $# -gt 0 ] || set -- outer outer+own member member+own member+sys member+own+sys submodule+own none+own unrelated+sys
mkdir -p "$W/home" "$W/stub"
REALPY=$(command -v python3)
sp() { p=$1; shift; env PATH="$W/stub:$PATH" HOME="$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 \
  "$BIN" "$@" --cwd "$p" 2>&1; }
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  n=$((n+1)); git=${spec%%+*}; d="$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_')"
  outer="$d/outer"; app="$outer/packages/app"
  SITE="$W/sys$n/lib/python3.13/site-packages"
  mkdir "$d" || { echo "[$spec] $d exists: use a new work dir"; continue; }; mkdir -p "$SITE" "$app"
  printf '#!/bin/sh\necho "%s"\n' "$SITE" > "$W/stub/python3"; chmod +x "$W/stub/python3"; cp "$W/stub/python3" "$W/stub/python"
  if [ "$git" = unrelated ]; then printf '[tool.ruff]\nline-length = 100\n' > "$outer/pyproject.toml"
  else printf '[project]\nname = "ws"\nversion = "0.1.0"\nrequires-python = ">=3.9"\n\n[tool.uv.workspace]\nmembers = ["packages/*"]\n' > "$outer/pyproject.toml"; fi
  printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["%s==%s"]\n' "$PKG" "$VER" > "$app/pyproject.toml"
  case "$git" in
    outer) git init -q "$outer";;
    member|unrelated) git init -q "$app";;
    submodule) (cd "$app" && git init -q . && git add pyproject.toml && git -c user.name=row -c user.email=row@example.com commit -qm member) \
        && mv "$app" "$d/app-src" && git init -q "$outer" \
        && (cd "$outer" && git -c protocol.file.allow=always submodule add -q "$d/app-src" packages/app 2>/dev/null) \
        && [ -f "$app/.git" ] || { echo "[$spec] submodule add failed"; continue; };;
    none) ;;
    *) echo "[$spec] unknown git place"; continue;;
  esac
  if [ "$git" = unrelated ]; then (cd "$app" && uv lock -q && uv sync -q) || { echo "[$spec] uv sync failed"; continue; }
  else
    (cd "$outer" && uv lock -q && uv sync -q --all-packages) || { echo "[$spec] uv sync failed"; continue; }
    case "$spec" in *+own*) (cd "$app" && uv venv -q .venv && uv pip install -q --python .venv/bin/python "$PKG==$VER") || { echo "[$spec] own venv failed"; continue; };; esac
  fi
  case "$spec" in *+sys*) uv pip install -q --python "$REALPY" --target "$SITE" "$PKG==$VER" || { echo "[$spec] sys install failed"; continue; };; esac
  rootcopy=$(ls "$outer"/.venv/lib/python*/site-packages/$MEMBER 2>/dev/null || echo "$outer/.venv/none"); owncopy=$(ls "$app"/.venv/lib/python*/site-packages/$MEMBER 2>/dev/null || echo "$app/.venv/none"); syscopy="$SITE/$MEMBER"
  from=$rootcopy; [ -f "$from" ] || from=$owncopy
  "$REALPY" "$HERE/../stage.py" "$app" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$MEMBER=$from=\n# socket-patched\n" > /dev/null
  loads=$(cd "$app" && uv run -q --frozen python -c "import $PKG,os; print(os.path.join(os.path.dirname(os.path.dirname($PKG.__file__)), '$MEMBER'))" 2>&1 | tail -1)
  out=$(sp "$app" apply --offline); ac=$?; printf '%s\n' "$out" > "$d/apply.out"
  chk=$(sp "$app" apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$d/check.out"
  vout=$(sp "$app" vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?; printf '%s\n' "$vout" > "$d/vex.out"
  st=$([ -f "$d/vex.json" ] && "$REALPY" -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  case "$loads" in "$outer/.venv/"*) lw="the root .venv";; "$app/.venv/"*) lw="the member .venv";; *) lw="$loads";; esac
  printf '[%-14s] apply exit %s: %s\n' "$spec" "$ac" "$(printf '%s\n' "$out" | grep -m1 -iE 'applied|not installed|stale|Error|refus' | cut -c1-170)"
  printf '                 root .venv: %-8s | member .venv: %-8s | interpreter: %-8s | uv run loads %s: %s | apply --check exit %s | vex exit %s  %s\n' \
    "$(state "$rootcopy")" "$(state "$owncopy")" "$(state "$syscopy")" "$lw" "$(state "$loads")" "$cc" "$vc" "$st"
done
