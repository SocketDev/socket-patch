#!/bin/bash
# usage: pymove.sh <po|pd|uv|rq> <port>   env: PKG (idna), FROM (3.6), TO (3.7), MEMBER (idna/core.py), NOPATCH=1
# moverow.sh's rule for one Python project (Poetry, PDM as `uvx pdm==2.29.7`, uv, a requirements.txt): the
# release $PKG==$FROM is vendored, the tool's own add moves the project to $TO, and the scan the check names
# (`scan --mode vendored --prune`) runs with a patch of $TO on offer. Then the check, the prune again, the
# tool's locked install into a fresh venv, and each undo of the old purl from a copy. ../pypi/pyapi.py serves
# one wheel, so it is started for $FROM and restarted on the same port for $TO under a second uuid; the old
# release is in no lock by then, so no scan asks for it. NOPATCH=1 leaves the stand-in on $FROM (the control:
# the new release has no patch). ROWS_HOME holds sp-main; the project is made under $ROWS_HOME/pymove/<label>-<port>.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); fx=$1; PORT=$2
PKG=${PKG:-idna}; FROM=${FROM:-3.6}; TO=${TO:-3.7}; MEMBER=${MEMBER:-idna/core.py}; SP=$R/sp-main
w=$R/pymove/$fx-$PORT${NOPATCH:+-nopatch}; rm -rf $w; mkdir -p $w/proj $w/wheels
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 POETRY_VIRTUALENVS_IN_PROJECT=true
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PDM="uvx pdm==2.29.7"
for v in $FROM $TO; do python3 -m pip download -q --no-deps --only-binary :all: -d $w/wheels $PKG==$v > $w/dl-$v.log 2>&1; done
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1
  PYAPI_UUID=$2 python3 $HERE/../pypi/pyapi.py $PORT $w/api.log $(ls $w/wheels/$PKG-$1-*.whl) $PKG $1 $MEMBER > $w/api-$1.out 2>&1 & HPID=$!; sleep 1.5; }
trap 'kill $HPID 2>/dev/null' EXIT
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["%s==%s"]\n%s' $PKG $FROM "$1" > pyproject.toml; }
first() { case $fx in
  po) pyproject $'\n[tool.poetry]\npackage-mode = false\n'; poetry lock -q && poetry install -q --no-root ;;
  pd) pyproject ''; $PDM lock -q && $PDM install -q; rm -rf .pdm-python demo.egg-info ;;
  uv) pyproject ''; uv lock -q && uv sync -q ;;
  rq) printf '%s==%s\n' $PKG $FROM > requirements.txt; uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt ;;
  esac; }
add() { case $fx in
  po) poetry add -q "$PKG==$TO" ;;
  pd) $PDM add -q "$PKG==$TO"; rm -rf .pdm-python ;;
  uv) uv add -q "$PKG==$TO" ;;
  rq) python3 - <<EOF
import re
lines=open('requirements.txt').read().splitlines(keepends=True)
out=[('$PKG==$TO\n' if ('$PKG' in l and not l.lstrip().startswith(('#','-'))) else l) for l in lines]
open('requirements.txt','w').writelines(out)
EOF
      uv pip install -q --python .venv/bin/python -r requirements.txt ;;
  esac; }
locked() { rm -rf $w/fz; mkdir $w/fz; (tar cf - --exclude=./.venv --exclude=./.git . | (cd $w/fz && tar xf -)); (cd $w/fz; case $fx in
  po) poetry check --lock -q > $w/fz-$1.log 2>&1; echo "      poetry check --lock: exit $?"; poetry install -q --no-root >> $w/fz-$1.log 2>&1 ;;
  pd) $PDM install -q --frozen-lockfile > $w/fz-$1.log 2>&1 ;;
  uv) uv lock --check -q > $w/fz-$1.log 2>&1; echo "      uv lock --check: exit $?"; uv sync -q --locked >> $w/fz-$1.log 2>&1 ;;
  rq) uv venv -q .venv && uv pip install -q --python .venv/bin/python -r requirements.txt > $w/fz-$1.log 2>&1 ;;
  esac; echo "      locked install in a fresh copy: exit $?  $(grep -m2 -i 'error\|fail' $w/fz-$1.log | cut -c1-200 | tr '\n' ' ')"
  echo "      installed: $(ls -d .venv/lib/python*/site-packages/$PKG-*.dist-info 2>/dev/null | sed 's#.*/##') $(tail -1 .venv/lib/python*/site-packages/$MEMBER 2>/dev/null | cut -c1-30)"); }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('      not json:', open('$1').read()[:400].replace('\n',' | ')); sys.exit()
print('      status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
seen=set()
for ev in e.get('events',[]):
    if ev.get('errorCode') in ('vendor_prebuilt_downloaded','vendor_check_ok'): continue
    t=(ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or ev.get('message') or '')[:320])
    if t in seen: continue
    seen.add(t); print('       ',*t)
for wn in e.get('warnings',[]) or []:
    print('        W',wn.get('code'),(wn.get('message') or wn.get('detail') or '')[:320])
"; }
state() { python3 -c "
import json,os,glob
try: s=json.load(open('.socket/vendor/state.json'))['entries']
except Exception: s={}
wired=set()
for f in ('pyproject.toml','poetry.lock','pdm.lock','uv.lock','requirements.txt'):
    if os.path.exists(f):
        for l in open(f):
            if '.socket/vendor/pypi/' in l: wired.add(l.split('.socket/vendor/pypi/')[1][:8])
print('      ledger:', ', '.join('%s -> %s' % (p.split('/')[-1], e['uuid'][:8]) for p,e in s.items()) or 'none',
      '| on disk:', ' '.join(sorted(d[:8] for d in os.listdir('.socket/vendor/pypi'))) if os.path.isdir('.socket/vendor/pypi') else 'no .socket/vendor/pypi',
      '| wired:', ' '.join(sorted(wired)) or 'nothing')"; }
run() { local name=$1; shift; $SP "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "    $* -> exit $?"; summ $w/$name.json; state; }
serve $FROM a0000000-1111-4111-8111-000000000000
cd $w/proj; git init -q .
first > $w/first.log 2>&1; echo "== $fx: $PKG==$FROM vendored, then the tool's add of $PKG==$TO; ${NOPATCH:+no }patch of $TO on offer   (first install exit $?)"
run s1 scan --mode vendored --yes
add > $w/add.log 2>&1; echo "    the add of $PKG==$TO: exit $?  $(grep -m2 -i 'error\|fail\|unsatisf\|conflict' $w/add.log | cut -c1-220 | tr '\n' ' ')"; state
echo "      now declared: $(grep -h -m1 "$PKG" pyproject.toml requirements.txt 2>/dev/null | cut -c1-160)   locked: $(grep -h -A1 "^name = \"$PKG\"" poetry.lock pdm.lock uv.lock 2>/dev/null | grep version | tr '\n' ' ')"
locked added
run c1 vendor --check
[ -z "$NOPATCH" ] && serve $TO a0000001-1111-4111-8111-000000000001
run s2 scan --mode vendored --prune --yes
locked rescanned
run c2 vendor --check
run s3 scan --mode vendored --prune --yes
run c3 vendor --check
cd $w; for u in remove rollback revert; do rm -rf $w/$u; cp -a $w/proj $w/$u; done
echo "  -- each undo from a copy of that state"
(cd $w/remove && run u-remove remove pkg:pypi/$PKG@$FROM --yes && run u-remove-c vendor --check)
(cd $w/rollback && run u-rollback rollback pkg:pypi/$PKG@$FROM --yes && run u-rollback-c vendor --check)
(cd $w/revert && run u-revert vendor --revert --yes && run u-revert-s scan --mode vendored --prune --yes && run u-revert-c vendor --check)
