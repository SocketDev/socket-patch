#!/bin/bash
# usage: pyrows.sh <work-dir> <cli>
# pip's --uploaded-prior-to and uv's --exclude-newer over a requirements.txt pin, hosted and vendored, against
# ../pypi/pyapi.py serving a patched idna 3.6 wheel (uploaded 2023-11-25). Each installer runs with a cutoff
# after the release (2024) and one before it (1990: the gate has teeth), before the scan and after it.
# Needs PyPI, uv, and a pip with --uploaded-prior-to (26.0 or later; the work dir's venv). PORT (default 8772).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8772}; N=idna; V=3.6; WHEEL=idna-3.6-py3-none-any.whl
UW=c05567e9c24a6b9faaa835c4821bad0590fbb9d5779e7caa6e1cc4978e7eb24f; US=9ecdbbd083b06798ae1e86adcbfe8ab1479cf864e4ee30fe4e46a003d12491ca
cd "$W"; [ -x venv/bin/pip ] || python3 -m venv venv; [ -f dl/$WHEEL ] || venv/bin/pip download $N==$V --no-deps -d dl -q
python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$W/dl/$WHEEL" $N $V idna/core.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
PSHA=$(cut -d' ' -f3 "$W/api.out")
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>/dev/null; }
mk() { rm -rf "g-$1"; mkdir -p "g-$1"; cd "g-$1"; git init -q .; }
(mk plain;  printf '%s==%s\n' $N $V > requirements.txt)
(mk hashed; printf '%s==%s \\\n    --hash=sha256:%s \\\n    --hash=sha256:%s\n' $N $V $UW $US > requirements.txt)
for fx in g-plain g-hashed; do (cd $fx && python3 -m venv .venv && .venv/bin/pip install -q --disable-pip-version-check -r requirements.txt 2>&1 | tail -1; printf '.venv/\n' > .gitignore); done
pipdry() { (cd "$1" && PIP_UPLOADED_PRIOR_TO=$2 "$W/venv/bin/pip" install --dry-run --no-deps --no-cache-dir --disable-pip-version-check --report "$W/report.json" -r requirements.txt > "$W/pip.out" 2>&1; code=$?
  got=$(python3 -c "
import json
try:
    r=json.load(open('$W/report.json')); print(';'.join('PATCHED' if i['download_info']['archive_info'].get('hashes',{}).get('sha256')=='$PSHA' else 'upstream' for i in r['install']))
except Exception as e: print('-')" 2>/dev/null); rm -f "$W/report.json"
  echo -n "pip<$2: exit=$code [$got] $(grep -m1 'ERROR' "$W/pip.out" | cut -c1-110)"); }
uvdry() { (cd "$1" && rm -rf "$W/uvenv" && uv venv -q "$W/uvenv" && UV_EXCLUDE_NEWER=$2 uv pip install --no-cache --no-deps --python "$W/uvenv/bin/python" -r requirements.txt > "$W/uv.out" 2>&1; code=$?
  got=$(tail -c 20 "$W"/uvenv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q 'socket-patched' && echo PATCHED || { [ -f "$(ls "$W"/uvenv/lib/python*/site-packages/idna/core.py 2>/dev/null | head -1)" ] && echo upstream || echo -; })
  echo -n "uv<$2: exit=$code [$got] $(grep -m1 -i 'error\|×\|because' "$W/uv.out" | cut -c1-110)"); }
both() { echo "   $1 $(pipdry $2 2024-01-01T00:00:00Z) | $(pipdry $2 1990-01-01T00:00:00Z)"; echo "   $1 $(uvdry $2 2024-01-01T00:00:00Z) | $(uvdry $2 1990-01-01T00:00:00Z)"; }
for fx in plain hashed; do for mode in hosted vendored; do
  d=r-$fx-$mode; rm -rf $d; cp -a g-$fx $d
  echo "== $fx [$mode]"; both before: $d
  sp $d scan --mode $mode --yes --json > $d.json; code=$?
  echo "   scan exit=$code $(python3 -c "
import json; d=json.load(open('$d.json')); s=d.get('summary',{}); print('status=%s applied=%s' % (d.get('status'), s.get('applied')))")"
  both after:  $d
  if [ $mode = vendored ]; then sp $d vendor --revert --yes --json > $d.undo.json; else sp $d rollback --yes --json > $d.undo.json; fi
  echo "   undo exit=$? requirements.txt $(cmp -s $d/requirements.txt g-$fx/requirements.txt && echo 'byte for byte' || echo DIFFERS)"
done; done
