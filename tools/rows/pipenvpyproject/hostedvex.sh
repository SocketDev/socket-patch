#!/bin/bash
# usage: [PV=2027.0.0] hostedvex.sh <work dir> <cli> <port> [rows]
# Hosted and vendored mode over a virtualenv in Pipenv's default place ($HOME/.local/share/virtualenvs, no
# PIPENV_VENV_IN_PROJECT) that still holds the registry build: the scan's stale-install warning and `vex`
# before any reinstall. Rows: `pipfile` (control), `pyproject` (pyproject.toml and pylock.toml alone).
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; PV=${PV:-2027.0.0}
export PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost; unset PIPENV_VENV_IN_PROJECT VIRTUAL_ENV WORKON_HOME
[ -n "${INPROJECT:-}" ] && export PIPENV_VENV_IN_PROJECT=1   # the control: ./.venv, a directory
UVX=$(command -v uvx); UVCACHE=$(uv cache dir 2>/dev/null)
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
row() { # shape mode
  local label=$1-$2 h=$W/home-$1-$2 d=$W/$1-$2/app; rm -rf "$h" "$W/$1-$2"; mkdir -p "$h" "$d"
  pe() { (cd "$d" && env HOME="$h" UV_CACHE_DIR="$UVCACHE" UV_TOOL_DIR="$W/uvtools" "$UVX" -q --python 3.12 pipenv==$PV "$@"); }
  sp() { (cd "$d" && env HOME="$h" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@" 2>&1 | grep -v 'api-token does not look\|Got: tok'; exit ${PIPESTATUS[0]}); }
  case $1 in
    pipfile) printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > "$d/Pipfile"; pe install > "$W/$label.make.log" 2>&1;;
    pyproject) printf '[dependency-groups]\napp = []\n' > "$d/pyproject.toml"; pe install six==1.16.0 > "$W/$label.make.log" 2>&1;;
  esac
  imp() { pe run python -c 'import six; print("patched" if open(six.__file__).read().rstrip().endswith("# socket-patched") else "unpatched")' 2>/dev/null | tail -1; }
  echo "== $1, $2: files $(ls -A "$d" | tr '\n' ' '); pipenv --venv: $(pe --venv 2>/dev/null | tail -1 | sed "s#$W/##")"
  sp scan --mode $2 --yes --json $API > "$W/$label.scan.json"; echo "  scan: exit $? $(python3 -c "
import json,sys
e=json.load(open(sys.argv[1])); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}))
for w in (e.get('warnings') or []):
    if 'stale' in (w.get('code') or '') or 'reinstall' in (w.get('code') or ''): print('     ', w.get('code'), '|', (w.get('detail') or '')[:230])" "$W/$label.scan.json")"
  echo "  what pipenv run python imports (no reinstall): $(imp)"
  if [ $2 = hosted ]; then out=$(sp vex $API --product pkg:generic/app@1 --output "$W/$label.vex.json"); else out=$(sp vex --offline --product pkg:generic/app@1 --output "$W/$label.vex.json"); fi
  echo "  vex: exit $? | $(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print([(s['status'], s.get('justification'), [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])]) for s in d['statements']])" "$W/$label.vex.json" 2>/dev/null) $(printf '%s' "$out" | grep -v '^$' | head -2 | cut -c1-260 | tr '\n' ' ')"
  [ $2 = vendored ] && { out=$(sp vendor --check); echo "  vendor --check: exit $? | $(printf '%s' "$out" | grep -v '^$' | head -1 | cut -c1-200)"; }
  pe sync > "$W/$label.sync.log" 2>&1; echo "  after pipenv sync (exit $?): imports $(imp)"
  pe --rm > /dev/null 2>&1; pe sync > "$W/$label.sync2.log" 2>&1; echo "  after pipenv --rm and pipenv sync (exit $?): imports $(imp)"
}
for r in ${@:4}; do row ${r%%:*} ${r##*:}; done
