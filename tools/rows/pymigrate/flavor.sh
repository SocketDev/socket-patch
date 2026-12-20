#!/bin/bash
# flavor.sh <first> <second> <port>     first, second: po | pd | uv | rq
# ../yupgrade/flavor.sh for one Python project: idna==3.6 is patched (MODE:
# vendored or hosted) under the first tool, the project moves to the second
# (the first lock deleted unless KEEP=1, the second tool's lock written), then
# the check and `vex`, the undo from a copy (the order "undo, then scan"), a
# second scan, the check, the undo twice and the second tool's locked install
# into a fresh copy. After each step it prints the ledger's flavor and wiring
# kinds and the files that name the patch.
# `rq uv` moves with `uv add -r requirements.txt` (uv reads the vendored line);
# IMPORT=0 writes the pyproject by hand instead. SCAN2=0 skips the second scan.
# UNDO picks the undo (default: rollback --yes). ROWS_HOME holds sp-main.
set -u
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); FIRST=$1; SECOND=$2; PORT=$3
MODE=${MODE:-vendored}; UNDO=${UNDO:-rollback --yes}; PKG=idna; VER=3.6; MEMBER=idna/core.py; SP=$R/sp-main
w=$R/pymigrate/$MODE-$FIRST-to-$SECOND${KEEP:+-keep}${TAG:-}; rm -rf $w; mkdir -p $w/proj $w/wheels
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=true NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PDM="uvx pdm==2.29.7"
python3 -m pip download -q --no-deps --only-binary :all: -d $w/wheels $PKG==$VER > $w/dl.log 2>&1
python3 $HERE/../pypi/pyapi.py $PORT $w/api.log $(ls $w/wheels/$PKG-$VER-*.whl) $PKG $VER $MEMBER > $w/api.out 2>&1 & HPID=$!; sleep 1.5
trap 'kill $HPID 2>/dev/null' EXIT
lockof() { case $1 in po) echo poetry.lock;; pd) echo pdm.lock;; uv) echo uv.lock;; rq) echo requirements.txt;; esac; }
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["%s==%s"]\n' $PKG $VER > pyproject.toml; }
lock() { case $1 in
  po) grep -q 'tool.poetry' pyproject.toml || printf '\n[tool.poetry]\npackage-mode = false\n' >> pyproject.toml; poetry lock -q && poetry install -q --no-root ;;
  pd) $PDM lock -q && $PDM install -q; rm -rf .pdm-python demo.egg-info ;;
  uv) uv lock -q && uv sync -q ;;
  rq) printf '%s==%s\n' $PKG $VER > requirements.txt; uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt ;;
  esac; }
locked() { rm -rf $w/fz; mkdir $w/fz; (tar cf - --exclude=./.venv --exclude=./.git . | (cd $w/fz && tar xf -)); (cd $w/fz; export UV_CACHE_DIR=$w/uvcache; rm -rf $w/uvcache; case $SECOND in
  po) poetry check --lock -q > $w/fz.log 2>&1; echo "      poetry check --lock: exit $?"; poetry install -q --no-root >> $w/fz.log 2>&1 ;;
  pd) $PDM install -q --frozen-lockfile > $w/fz.log 2>&1 ;;
  uv) uv lock --check -q > $w/fz.log 2>&1; echo "      uv lock --check: exit $?"; uv sync -q --locked >> $w/fz.log 2>&1 ;;
  rq) uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt > $w/fz.log 2>&1 ;;
  esac; echo "      locked install in a fresh copy: exit $?  $(grep -m2 -i 'error\|fail\|not found\|no such' $w/fz.log | cut -c1-220 | tr '\n' ' ')"
  echo "      installed: $(ls -d .venv/lib/python*/site-packages/$PKG-*.dist-info 2>/dev/null | sed 's#.*/##') $(tail -1 .venv/lib/python*/site-packages/$MEMBER 2>/dev/null | cut -c1-30)"); }
state() { python3 - <<'PY'
import json,os
try: s=json.load(open('.socket/vendor/state.json'))['entries']
except Exception: s={}
led=[]
for p,e in s.items():
    kinds={}
    for r in e.get('wiring',[]): kinds.setdefault(r.get('file','?'),[]).append(r.get('kind'))
    led.append('%s flavor=%s uuid=%s wiring=%s' % (p.split('/')[-1], e.get('flavor'), e['uuid'][:8], '; '.join('%s: %s' % (f,','.join(k)) for f,k in kinds.items())))
names=[]
for f in ('pyproject.toml','poetry.lock','pdm.lock','uv.lock','requirements.txt','Pipfile','Pipfile.lock','pylock.toml'):
    if os.path.exists(f):
        t=open(f).read(); n=t.count('.socket/vendor/pypi/')+t.count('/patch/pypi/')
        names.append('%s:%d' % (f,n))
art=os.path.isdir('.socket/vendor/pypi') and os.listdir('.socket/vendor/pypi')
man=os.path.exists('.socket/manifest.json') and list(json.load(open('.socket/manifest.json')).get('patches',{}))
print('      ledger:', ' | '.join(led) or 'none'); print('      files naming the patch:', ' '.join(names), '| artifact:', 'kept' if art else 'none', '| manifest:', man or 'none')
PY
}
summ() { python3 - "$1" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('      not json:', raw[:500].replace('\n',' | ')); sys.exit()
print('      status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
seen=set()
for ev in e.get('events',[]):
    if ev.get('errorCode') in ('vendor_prebuilt_downloaded','vendor_check_ok'): continue
    t=(ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or ev.get('message') or '')[:360])
    if t in seen: continue
    seen.add(t); print('       ',*t)
for wn in e.get('warnings',[]) or []:
    print('        W',wn.get('code'),(wn.get('message') or wn.get('detail') or '')[:360])
if e.get('error'): print('        E', str(e.get('error'))[:360])
PY
}
run() { local name=$1; shift; $SP "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "    socket-patch $* -> exit $?"; summ $w/$name.json; [ -s $w/$name.err ] && echo "      stderr: $(head -c 400 $w/$name.err | tr '\n' ' ')"; state; }
cd $w/proj; git init -q .
[ $FIRST != rq ] && pyproject
lock $FIRST > $w/first.log 2>&1; echo "== $MODE: $PKG==$VER under $FIRST, then a move to $SECOND${KEEP:+ (first lock kept)}   (first install exit $?)"
run s1 scan --mode $MODE --yes
cp "$(lockof $FIRST)" $w/first-lock.bak; lockof $FIRST > $w/first-lock.name
echo "  -- the move to $SECOND"; rm -rf .venv
if [ $FIRST = rq ] && [ $SECOND = uv ] && [ "${IMPORT:-1}" = 1 ]; then
  printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = []\n' > pyproject.toml
  uv add -q -r requirements.txt > $w/move.log 2>&1; echo "    uv add -r requirements.txt: exit $?  $(grep -m2 -i 'error\|fail' $w/move.log | cut -c1-200)"
  [ -z "${KEEP:-}" ] && rm -f requirements.txt
else
  [ -f pyproject.toml ] || pyproject
  [ -z "${KEEP:-}" ] && [ $FIRST != $SECOND ] && rm -f "$(lockof $FIRST)"
  [ $FIRST = $SECOND ] && rm -f "$(lockof $FIRST)"
  lock $SECOND > $w/move.log 2>&1; echo "    $SECOND writes its lock: exit $?  $(grep -m2 -i 'error\|fail' $w/move.log | cut -c1-200)"
fi
state; echo "      declared: $(grep -h -m1 "$PKG" pyproject.toml requirements.txt 2>/dev/null | cut -c1-160 | tr '\n' ' ')"
rm -rf $w/moved; mkdir $w/moved; for f in pyproject.toml poetry.lock pdm.lock uv.lock requirements.txt; do [ -f $f ] && cp $f $w/moved/; done
run c1 vendor --check
$SP vex -O $w/vex1.json $API > $w/vex1.out 2>&1; echo "    socket-patch vex -> exit $?  statements: $(python3 -c "import json;print(len(json.load(open('$w/vex1.json')).get('statements',[])))" 2>/dev/null)  $(grep -m1 -i 'warn\|error\|omit' $w/vex1.out | cut -c1-200)"
rm -rf $w/undofirst; cp -a $w/proj $w/undofirst
echo "  -- the undo before a second scan, from a copy"
(cd $w/undofirst && run u0 $UNDO && for f in pyproject.toml poetry.lock pdm.lock uv.lock requirements.txt; do [ -f $f ] && { cmp -s $f $w/moved/$f && echo "      $f: as the move left it" || echo "      $f: DIFFERS from what the move left"; }; done)
if [ "${SCAN2:-1}" = 1 ]; then
  echo "  -- the second scan"
  run s2 scan --mode $MODE --yes
  run c2 vendor --check
fi
echo "  -- $UNDO"
run u1 $UNDO
echo "  -- $UNDO, again"
run u2 $UNDO
for f in pyproject.toml poetry.lock pdm.lock uv.lock requirements.txt; do [ -f $f ] && { cmp -s $f $w/moved/$f && echo "      $f: as the move left it" || { echo "      $f: DIFFERS from what the move left:"; diff $w/moved/$f $f | head -12 | sed 's/^/        /'; }; }; done
run c3 vendor --check
locked
