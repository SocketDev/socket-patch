#!/bin/bash
# nobinary.sh <new-work-dir> <cli> <rows-dir>: #2783's hosted rows on the
# built binary. A requirements.txt under `--no-binary` (in the file or in the
# project's uv.toml) through `scan --mode hosted`, then `uv pip install -r`.
# <rows-dir> is the ledger's tools/rows (for pypi/pyapi.py). Needs uv and PyPI.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; PORT=${PORT:-8493}
cd "$W"
WHEEL=six-1.16.0-py2.py3-none-any.whl
[ -f $WHEEL ] || pip download -q six==1.16.0 --no-deps -d . >/dev/null 2>&1
python3 "$ROWS/pypi/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" six 1.16.0 six.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o NO_PROXY=127.0.0.1,localhost "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
row() {  # row <label> <requirements text> [uv.toml text]
  local d="$W/$1"; mkdir "$d"; ( cd "$d" && git init -q . )
  printf '%b' "$2" > "$d/requirements.txt"; [ $# -ge 3 ] && printf '%b' "$3" > "$d/uv.toml"
  ( cd "$d" && uv venv -q .venv && uv pip install -q --no-cache --python .venv/bin/python -r requirements.txt ); local pre=$?
  cp "$d/requirements.txt" "$d/../$1.before"
  local out; out=$(sp "$d" scan --mode hosted --yes --json); local code=$?
  local sum; sum=$(printf '%s' "$out" | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
except Exception as e:
    print('not JSON'); sys.exit()
s=d.get('summary',{})
codes=sorted({w.get('code','?') for w in d.get('warnings',[])}|{e.get('errorCode') for e in d.get('events',[]) if e.get('errorCode')})
print('status=%s applied=%s skipped=%s codes=%s'%(d.get('status'),s.get('applied'),s.get('skipped'),codes))")
  local changed=no; cmp -s "$d/requirements.txt" "$d/../$1.before" || changed=yes
  ( cd "$d" && uv venv -q .venv2 && NO_PROXY=127.0.0.1,localhost uv pip install -q --no-cache --python .venv2/bin/python -r requirements.txt >/dev/null 2>"$d/../$1.uverr" ); local post=$?
  local mark=upstream; grep -q 'SOCKET\|socket' "$d"/.venv2/lib/python*/site-packages/six.py 2>/dev/null && tail -1 "$d"/.venv2/lib/python*/site-packages/six.py | grep -qi 'socket\|patch' && mark=patched
  echo "$1: install before exit=$pre | scan exit=$code $sum requirements changed=$changed | uv pip install after exit=$post ($mark) $(head -c 160 "$d/../$1.uverr" | tr '\n' ' ')"
}
row control      'six==1.16.0\n'
row nb-all       '--no-binary :all:\nsix==1.16.0\n'
row nb-six       '--no-binary six\nsix==1.16.0\n'
row nb-idna      '--no-binary idna\nsix==1.16.0\n'
row uvtoml-true  'six==1.16.0\n' 'no-binary = true\n'
row uvtoml-pip   'six==1.16.0\n' '[pip]\nno-binary = ["six"]\n'
