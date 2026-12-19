#!/bin/bash
# usage: rows.sh <work-dir> <cli> [mode...]   (default: hosted vendored)
# A requirements.txt whose pin sits beside a constraints file, with and without hashes there: real pip
# (the venv's, in <work-dir>/venv) installs each file before the scan and after it, against ../../pypi/pyapi.py
# serving a patched idna 3.6 wheel. A good row installs before and after, and after it the patched wheel.
# Each project has the pin installed in its own .venv. PIPS lists the pips to ask (default: the venv's; add
# "python3 -m pip" for the system one; the dry run targets the venv's empty site either way).
# Needs PyPI. PORT (default 8771). Prints one block per row.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; shift 2; MODES=${*:-hosted vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8771}; N=idna; V=3.6; WHEEL=idna-3.6-py3-none-any.whl
UW=c05567e9c24a6b9faaa835c4821bad0590fbb9d5779e7caa6e1cc4978e7eb24f; US=9ecdbbd083b06798ae1e86adcbfe8ab1479cf864e4ee30fe4e46a003d12491ca
cd "$W"; [ -x venv/bin/pip ] || python3 -m venv venv; [ -f dl/$WHEEL ] || venv/bin/pip download $N==$V --no-deps -d dl -q
python3 "$HERE/../../pypi/pyapi.py" $PORT "$W/api.log" "$W/dl/$WHEEL" $N $V idna/core.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
PSHA=$(cut -d' ' -f3 "$W/api.out")
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>/dev/null; }
H="--hash=sha256:$UW --hash=sha256:$US"
mk() { rm -rf "fresh-$1"; mkdir -p "fresh-$1"; cd "fresh-$1"; git init -q .; }
(mk c_hash;      printf -- '-c constraints.txt\n%s==%s\n' $N $V > requirements.txt; printf '%s==%s %s\n' $N $V "$H" > constraints.txt)
(mk c_hash_bare; printf -- '-c constraints.txt\n%s\n' $N > requirements.txt;        printf '%s==%s %s\n' $N $V "$H" > constraints.txt)
(mk c_hash_both; printf -- '-c constraints.txt\n%s==%s %s\n' $N $V "$H" > requirements.txt; printf '%s==%s %s\n' $N $V "$H" > constraints.txt)
(mk c_hash_cont; printf -- '--constraint constraints.txt\n%s==%s\n' $N $V > requirements.txt; printf '%s==%s \\\n    --hash=sha256:%s \\\n    --hash=sha256:%s\n' $N $V $UW $US > constraints.txt)
(mk c_hash_sub;  mkdir requirements; printf -- '-c requirements/constraints.txt\n%s==%s\n' $N $V > requirements.txt; printf '%s==%s %s\n' $N $V "$H" > requirements/constraints.txt)
(mk c_hash_range; printf -- '-c constraints.txt\n%s>=3\n' $N > requirements.txt;    printf '%s==%s %s\n' $N $V "$H" > constraints.txt)
(mk c_nohash;    printf -- '-c constraints.txt\n%s==%s\n' $N $V > requirements.txt; printf '%s==%s\n' $N $V > constraints.txt)
(mk c_nohash_req_hash; printf -- '-c constraints.txt\n%s==%s %s\n' $N $V "$H" > requirements.txt; printf '%s==%s\n' $N $V > constraints.txt)
(mk c_range_req_hash;  printf -- '-c constraints.txt\n%s==%s %s\n' $N $V "$H" > requirements.txt; printf '%s<4\n' $N > constraints.txt)
(mk no_c_hash;   printf '%s==%s %s\n' $N $V "$H" > requirements.txt)
for fx in fresh-*; do [ -d $fx/.venv ] || (cd $fx && python3 -m venv .venv && .venv/bin/pip install -q --disable-pip-version-check -r requirements.txt 2>&1 | tail -1; printf '.venv/\n' > .gitignore); done
PIPS=${PIPS:-"$W/venv/bin/pip"}
pipdry() { for PIP in $PIPS; do (cd "$1" && $PIP install --dry-run --no-deps --no-cache-dir --disable-pip-version-check --report "$W/report.json" -r requirements.txt > "$W/pip.out" 2>&1; code=$?
  got=$(python3 -c "
import json
try:
    r=json.load(open('$W/report.json')); print(';'.join('%s %s' % (i['metadata']['version'], 'PATCHED' if i['download_info']['archive_info'].get('hashes',{}).get('sha256')=='$PSHA' else ('upstream' if i['download_info']['archive_info'].get('hashes',{}).get('sha256') in ('$UW','$US') else 'other')) for i in r['install']))
except Exception as e: print('-')" 2>/dev/null); rm -f "$W/report.json"
  echo -n "exit=$code [$got] $(grep -m1 'ERROR\|THESE PACKAGES\|Expected sha256\|Got ' "$W/pip.out" | cut -c1-150); "); done; echo; }
for fx in c_hash c_hash_bare c_hash_both c_hash_cont c_hash_sub c_hash_range c_nohash c_nohash_req_hash c_range_req_hash no_c_hash; do for mode in $MODES; do
  d=r-$fx-$mode; rm -rf $d; cp -a fresh-$fx $d
  echo "== $fx [$mode]"; echo "   pip before: $(pipdry $d)"
  sp $d scan --mode $mode --yes --json > $d.json; code=$?
  echo "   scan exit=$code $(python3 - $d.json <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print('no json', e); sys.exit()
s=d.get('summary',{}); print('status=%s applied=%s skipped=%s failed=%s' % (d.get('status'), s.get('applied'), s.get('skipped'), s.get('failed')))
for e in d.get('events',[]):
    if e.get('errorCode') or e.get('reason') or e.get('error'): print('      event', e.get('action'), e.get('errorCode'), (e.get('reason') or e.get('error') or '')[:260])
for x in d.get('warnings',[]):
    if x.get('code')!='redirect_pypi_stale_install': print('      warn', x.get('code'), '|', (x.get('message') or x.get('detail') or '')[:260])
PY
)"
  (cd $d && for f in $(cd ../fresh-$fx && find . -name '*.txt'); do cmp -s $f ../fresh-$fx/$f || { echo "   $f:"; diff ../fresh-$fx/$f $f | grep '^[<>]' | sed "s#http://127.0.0.1:$PORT/patch/pypi/[^ ]*/#PATCH/#; s/$UW/UPSTREAM-WHEEL/g; s/$US/UPSTREAM-SDIST/g; s/$PSHA/PATCHED/g; s/^/      /" | cut -c1-200; }; done)
  echo "   pip after:  $(pipdry $d)"
done; done
