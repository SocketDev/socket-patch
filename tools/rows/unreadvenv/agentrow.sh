#!/bin/bash
# agentrow.sh <cli> <work-dir> [name ...]: an agent record in a pip project
# whose venv the run does not read, while the interpreter on PATH holds the
# same release. The interpreter is a stand-in: a `python3` that answers the
# site query with one directory outside any venv, so no run can write this
# machine's own Python. Both that directory and the project's venv get PyPI's
# wheel; the record is staged from the venv's file (../stage.py). Then
# `apply --offline`, which copy it changed, `apply --check` and `vex`.
# A name is the venv's path below the project; `<name>+active` sets
# VIRTUAL_ENV. Default: .venv env env+active. NOSYS=1 leaves the interpreter's
# directory empty (the release is in the venv alone). Needs uv, python3, git, PyPI.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
[ $# -gt 0 ] || set -- .venv env env+active
mkdir -p "$W/home" "$W/stub"
sp() { p=$1; shift; env PATH="$W/stub:$PATH" HOME="$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 \
  ${ACTIVE:+VIRTUAL_ENV="$ACTIVE"} "$BIN" "$@" --cwd "$p" 2>&1; }
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  n=$((n+1)); name=${spec%+active}; d="$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9+\n' '_')"
  SITE="$W/sys$n/lib/python3.13/site-packages"
  mkdir "$d" || { echo "[$spec] $d exists: use a new work dir"; continue; }; mkdir -p "$SITE"
  printf '#!/bin/sh\necho "%s"\n' "$SITE" > "$W/stub/python3"; chmod +x "$W/stub/python3"; cp "$W/stub/python3" "$W/stub/python"
  (cd "$d" && git init -q . && printf '%s==%s\n' "$PKG" "$VER" > requirements.txt && uv venv -q "$name" \
     && uv pip install -q --python "$name/bin/python" -r requirements.txt \
     && { [ "${NOSYS:-}" = 1 ] || uv pip install -q --python "$name/bin/python" --target "$SITE" -r requirements.txt; }) \
     || { echo "[$spec] install failed"; continue; }
  mine=$(ls "$d/$name"/lib/python*/site-packages/$MEMBER); theirs="$SITE/$MEMBER"
  python3 "$HERE/../stage.py" "$d" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$MEMBER=$mine=\n# socket-patched\n" > /dev/null
  ACTIVE=; [ "$spec" != "$name" ] && ACTIVE="$d/$name"
  out=$(sp "$d" apply --offline); ac=$?; printf '%s\n' "$out" > "$d/apply.out"
  chk=$(sp "$d" apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$d/check.out"
  vout=$(sp "$d" vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?; printf '%s\n' "$vout" > "$d/vex.out"
  st=$([ -f "$d/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  printf '[%-11s] apply exit %s: %s\n' "$spec" "$ac" "$(printf '%s\n' "$out" | grep -m1 -iE 'applied|not installed|stale|Error' | cut -c1-150)"
  printf '              the project venv copy: %-8s | the interpreter copy: %-8s | apply --check exit %s | vex exit %s  %s\n' "$(state "$mine")" "$(state "$theirs")" "$cc" "$vc" "$st"
done
