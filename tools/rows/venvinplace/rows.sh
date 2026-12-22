#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: a venv whose base Python was upgraded
# under it and that was then made again in place (`python3 -m venv .venv`,
# no --clear): it keeps lib/python3.13/site-packages beside the new
# lib/python3.14/site-packages, and bin/python is the newer build. The row
# gets there by removing the venv's interpreter links before the second
# `venv` call (venv keeps links that exist, so without that step bin/python
# stays the older build and nothing is stale). Rows:
#   both        the release is installed in both site dirs
#   stale-only  the newer build's site dir never got the release
#   reinstall   as `both`; after `apply`, pip reinstalls the release in the
#               live site dir (the registry's bytes), the old one stays patched
# Per row: `apply --offline`, each copy's state, what bin/python imports,
# `apply --check`, `vex`. Needs python3.13 and a uv-installed python3.14.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; FILE=${FILE:-itsdangerous/encoding.py}
OLD=${OLD:-$(command -v python3.13)}; NEW=${NEW:-$(ls "$HOME"/.local/share/uv/python/cpython-3.14.*/bin/python3.14 | grep -v freethreaded | tail -1)}
REALPY=$(command -v python3)
[ $# -gt 0 ] || set -- both stale-only reinstall
mkdir -p "$W/stub" "$W/sys/lib/python3.13/site-packages"
printf '#!/bin/sh\necho "%s"\n' "$W/sys/lib/python3.13/site-packages" > "$W/stub/python3"; chmod +x "$W/stub/python3"; cp "$W/stub/python3" "$W/stub/python"
export PIP_DISABLE_PIP_VERSION_CHECK=1
state() { if [ ! -f "$1" ]; then echo absent; elif tail -1 "$1" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
n=0
for spec in "$@"; do
  n=$((n+1)); d="$W/p$n-$spec"; app="$d/app"; mkdir -p "$app" "$d/home" || continue; git init -q "$app"; cd "$app"
  sp() { env PATH="$W/stub:$PATH" HOME="$d/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$app" 2>&1; }
  echo "$PKG==$VER" > requirements.txt
  "$OLD" -m venv .venv > "$d/setup.out" 2>&1 && .venv/bin/python -m pip install -q -r requirements.txt >> "$d/setup.out" 2>&1
  rm -f .venv/bin/python*; "$NEW" -m venv .venv >> "$d/setup.out" 2>&1
  [ "$spec" = stale-only ] || .venv/bin/python -m pip install -q -r requirements.txt >> "$d/setup.out" 2>&1
  old=.venv/lib/python3.13/site-packages/$FILE; new=.venv/lib/python3.14/site-packages/$FILE
  "$REALPY" "$STAGE" "$app" "a0000000-1111-4111-8111-000000000000=pkg:pypi/$PKG@$VER=$FILE=$app/$old=\n# socket-patched\n" > /dev/null
  out=$(sp apply --offline); ac=$?; printf '%s\n' "$out" > "$d/apply.out"
  s1="3.13: $(state "$old")  3.14: $(state "$new")"
  [ "$spec" = reinstall ] && .venv/bin/python -m pip install -q --force-reinstall --no-deps "$PKG==$VER" >> "$d/setup.out" 2>&1
  chk=$(sp apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$d/check.out"
  vout=$(sp vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?; printf '%s\n' "$vout" > "$d/vex.out"
  st=$([ -f "$d/vex.json" ] && "$REALPY" -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$d/vex.json" || echo 'no document')
  imp=$(.venv/bin/python -c "import $PKG,sys; print('python%d.%d' % sys.version_info[:2], $PKG.__file__)" 2>&1 | tail -1)
  case "$imp" in python*) f=$(dirname "$(dirname "${imp#* }")")/$FILE; imp="${imp%% *}: $(state "$f")";; *) imp="nothing ($(printf '%s' "$imp" | cut -c1-50))";; esac
  printf '[%-10s] apply exit %s | after apply %s | at the check 3.13: %s  3.14: %s | bin/python imports %s | apply --check exit %s | vex exit %s  %s\n' "$spec" "$ac" "$s1" "$(state "$old")" "$(state "$new")" "$imp" "$cc" "$vc" "$st"
done
