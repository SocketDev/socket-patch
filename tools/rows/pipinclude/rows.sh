#!/bin/bash
# usage: rows.sh <work dir> <cli> <tools/rows dir> [include name ...]      (PORT, default 8791; MODE=vendored|hosted)
# A pip project that pins six==1.16.0 in a file its requirements.txt includes with `-r <name>`
# (`-`: in requirements.txt itself). Against ../pypi/pyapi.py: the scan, the commit installed by
# pip in a fresh clone, `vendor --check`, `vex`, and each undo against the tree before the scan.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; shift 3
PORT=${PORT:-8791}; MODE=${MODE:-vendored}
WHEEL=six-1.16.0-py2.py3-none-any.whl
cd "$W"
[ -f $WHEEL ] || pip download -q --no-deps six==1.16.0 -d . >/dev/null 2>&1
python3 "$ROWS/pypi/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" six 1.16.0 six.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o GIT_CEILING_DIRECTORIES="$W" "$BIN" "$@" --cwd "$p"; }
js() { python3 -c "
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print('not json:', open(sys.argv[1]).read()[:200].replace(chr(10),' | ')); sys.exit()
acts={}
for e in d.get('events',[]): acts[e['action']]=acts.get(e['action'],0)+1
codes=sorted({e.get('errorCode') or (e.get('details') or {}).get('code') or '' for e in d.get('events',[]) if e['action'] in ('failed','skipped')}-{''})
err=(d.get('error') or {}).get('code')
st=len(d.get('statements',[])) if 'statements' in d else None
print(d.get('status'), acts, ('error='+err) if err else '', codes, 'warnings', sorted({w.get('code') for w in d.get('warnings',[]) if isinstance(w,dict)}), ('statements=%d'%st) if st is not None else '')" "$1"; }
tree() { (cd "$1" && find . -type f -not -path './.git/*' -not -path './.venv/*' | sort | while read f; do printf '%s %s\n' "$(sha256sum < "$f" | cut -c1-12)" "$f"; done); }
for name in "$@"; do
  label=$(echo "$name" | tr '/ ' '__'); [ "$name" = - ] && label=control
  d="$W/$MODE-$label"; rm -rf "$d" "$d".*; mkdir -p "$d"; cd "$d"; git init -q .; git config user.email a@b.c; git config user.name a
  printf '.venv/\n' > .gitignore
  if [ "$name" = - ]; then printf 'six==1.16.0\n' > requirements.txt
  else mkdir -p "$(dirname "$name")"; printf 'six==1.16.0\n' > "$name"; printf -- '-r %s\n' "$name" > requirements.txt; fi
  uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt
  git add -A; git commit -qm before; tree . > "$d.before"
  echo "== $MODE, the pin in ${name/#-/requirements.txt}"
  sp "$d" scan --mode $MODE --yes --json > "$d.scan.json" 2> "$d.scan.err"; echo "   scan: exit $? $(js "$d.scan.json")"
  tree . > "$d.after"; echo "   wrote: $(diff "$d.before" "$d.after" | grep '^[<>]' | awk '{print $1 $3}' | sort -u | tr '\n' ' ')"
  git add -A; git commit -qm scanned 2>/dev/null
  rm -rf "$d.clone"; git clone -q "$d" "$d.clone"
  (cd "$d.clone" && uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt > "$d.pip.out" 2>&1; echo "   fresh clone, uv pip install -r requirements.txt: exit $? six.py ends: $(tail -c 60 .venv/lib/python*/site-packages/six.py 2>/dev/null | tr '\n' ' ' | tail -c 45)")
  if [ "$MODE" = vendored ]; then sp "$d.clone" vendor --check --json > "$d.check.json" 2> "$d.check.err"; echo "   fresh clone, vendor --check: exit $? $(js "$d.check.json")"; fi
  rm -f "$d.vex.doc"; sp "$d.clone" vex --output "$d.vex.doc" > "$d.vex.out" 2> "$d.vex.err"; echo "   fresh clone, vex: exit $? $(python3 -c "
import json,sys,os
if not os.path.exists(sys.argv[1]): print('no document'); sys.exit()
d=json.load(open(sys.argv[1])); print('statements', len(d.get('statements',[])), sorted({s.get('status') for s in d.get('statements',[])}))" "$d.vex.doc") $(grep -m2 -i 'error\|warning' "$d.vex.err" | cut -c1-220 | tr '\n' ' ')"
  for undo in "vendor --revert --yes" "rollback --yes" "remove pkg:pypi/six@1.16.0 --yes"; do
    [ "$MODE" = hosted ] && [ "${undo%% *}" = vendor ] && continue
    u="$d.undo"; rm -rf "$u"; cp -a "$d" "$u"
    sp "$u" $undo --json > "$u.json" 2> "$u.err"; code=$?
    tree "$u" > "$u.tree"
    echo "   $undo: exit $code $(js "$u.json") | left: $(diff "$d.before" "$u.tree" | grep '^[<>]' | awk '{print $1 $3}' | sort -u | tr '\n' ' ')"
  done
done
