#!/bin/bash
# rows.sh <cli> <work-dir> [name ...]: a hosted pin over a virtualenv the run
# does not read. One requirements.txt project per venv location, the real
# wheel installed there from PyPI, `scan --mode $MODE` against
# ../pypi/pyapi.py, then `vex` with no reinstall: the venv still holds the
# registry's bytes.
#   name            the venv's path below the project (.venv, venv, env,
#                   .tox/py313, ...); `<name>+active` runs every command with
#                   VIRTUAL_ENV set to it; `none` builds no venv (a lock-only
#                   checkout)
#   MODE            hosted (default) | vendored
#   TOOL            uv (default: `uv venv`, `uv pip install`) | pip
#                   (`python3 -m venv`, the venv's own pip)
#   REINSTALL=1     after the scan, run the tool's install from the rewritten
#                   requirements.txt in that venv, then `vex`
#   PKG VER WHEEL WHEEL_URL MEMBER   the release (default itsdangerous 2.2.0,
#                   which this sandbox's Python does not hold)
# HOME is an empty directory for every socket-patch run, so no user site and
# no user config are read. Needs uv or pip, python3, curl, git and PyPI.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8791}; MODE=${MODE:-hosted}; TOOL=${TOOL:-uv}
PKG=${PKG:-itsdangerous}; VER=${VER:-2.2.0}; MEMBER=${MEMBER:-itsdangerous/encoding.py}
WHEEL=${WHEEL:-itsdangerous-2.2.0-py3-none-any.whl}
WHEEL_URL=${WHEEL_URL:-https://files.pythonhosted.org/packages/04/96/92447566d16df59b2a776c0fb82dbc4d9e07cd95062562af01e408583fc4/$WHEEL}
[ $# -gt 0 ] || set -- .venv venv env env+active .tox/py313 none
cd "$W"; mkdir -p home
[ -f "$WHEEL" ] || curl -sSfLO "$WHEEL_URL" || { echo "no wheel"; exit 2; }
python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" $PKG $VER $MEMBER > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env HOME="$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o NO_PROXY=127.0.0.1,localhost ${ACTIVE:+VIRTUAL_ENV="$ACTIVE"} "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkvenv() { if [ "$TOOL" = pip ]; then python3 -m venv "$1"; else uv venv -q "$1"; fi; }
inst() { if [ "$TOOL" = pip ]; then NO_PROXY=127.0.0.1,localhost "$1/bin/pip" install -q --disable-pip-version-check -r requirements.txt
         else NO_PROXY=127.0.0.1,localhost uv pip install -q --python "$1/bin/python" -r requirements.txt; fi; }
copy() { f=$(ls "$1"/lib/python*/site-packages/$MEMBER 2>/dev/null | head -1)
         if [ -z "$f" ]; then echo none; elif tail -1 "$f" | grep -q 'socket-patched'; then echo patched; else echo registry; fi; }
statuses() { python3 - "$1" <<'PY'
import json,sys
try:
    doc=json.load(open(sys.argv[1]))
    print(",".join(sorted({s.get("status","?") for s in doc.get("statements",[])})) or "no statements")
except FileNotFoundError:
    print("no document")
PY
}
vexrow() { d=$1; rm -f "$d/vex.json"; vout=$(sp "$d" vex --product pkg:generic/demo --output "$d/vex.json"); vc=$?
  why=$(printf '%s\n' "$vout" | grep -oE 'not_applied|package_not_found|hash_mismatch|vendored_tree_out_of_sync|Wrote OpenVEX document with [0-9]+ statements?' | sort -u | tr '\n' ' ')
  printf '%s\n' "$vout" > "$d/vex$2.out"; printf 'vex exit %s  %s  (%s)' "$vc" "$(statuses "$d/vex.json")" "${why% }"; }
n=0
for spec in "$@"; do
  n=$((n+1)); name=${spec%+active}; d="$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9+\n' '_')"
  mkdir "$d" || { echo "[$spec] $d exists: use a new work dir"; continue; }
  (cd "$d" && git init -q . && printf '%s==%s\n' "$PKG" "$VER" > requirements.txt)
  if [ "$name" != none ]; then
    (cd "$d" && mkvenv "$name" && inst "$name") || { echo "[$spec] install failed"; continue; }
  fi
  ACTIVE=; [ "$spec" != "$name" ] && ACTIVE="$d/$name"
  out=$(sp "$d" scan --mode $MODE --yes); sc=$?; printf '%s\n' "$out" > "$d/scan.out"
  warned=no; printf '%s' "$out" | grep -q 'still differ from the patched hashes' && warned=yes
  printf '[%-11s] scan exit %s, stale-install warning: %-3s | installed: %-8s | %s\n' "$spec" "$sc" "$warned" "$([ "$name" = none ] && echo none || copy "$d/$name")" "$(vexrow "$d" '')"
  if [ "${REINSTALL:-}" = 1 ] && [ "$name" != none ]; then
    (cd "$d" && inst "$name") > "$d/reinstall.out" 2>&1; rc=$?
    printf '[%-11s]   after `%s install -r requirements.txt` (exit %s) | installed: %-8s | %s\n' "$spec" "$([ "$TOOL" = pip ] && echo pip || echo 'uv pip')" "$rc" "$(copy "$d/$name")" "$(vexrow "$d" 2)"
  fi
done
