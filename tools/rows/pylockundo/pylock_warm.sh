#!/bin/bash
# usage: pylock_warm.sh <label> <hosted|vendored> [rollback|revert|remove]   env: UVBIN (default uv), PORT (8473),
#   LOCK (default pylock.toml; pylock.<name>.toml), COMPILE=1 (the lock from `uv pip compile`, not `uv export`)
# A PEP 751 lock project (uv export): the scan, an install over the environment that holds the upstream
# build, the undo, installs over the environment that holds the patched build.
LOCK=${LOCK:-pylock.toml}; S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; UV=${UVBIN:-uv}
w=$S/py/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0", "idna==3.7"]\n' > pyproject.toml
if [ -n "$COMPILE" ]; then $UV pip compile -q pyproject.toml --python-version 3.12 --format pylock.toml -o $LOCK || exit 1; else $UV export -q --format pylock.toml -o $LOCK --no-emit-project || exit 1; fi; rm -f uv.lock; head -3 $LOCK | sed "s/^/    : /"
$UV venv -q .venv --python 3.12; PY=.venv/bin/python
six() { $PY -c 'import six; s=open(six.__file__).read(); print("    six: "+("PATCHED" if "socket-patched" in s else "upstream"))' 2>/dev/null || echo "    six: NOT INSTALLED"; ls .venv/lib/python*/site-packages/six-1.16.0.dist-info/direct_url.json >/dev/null 2>&1 && echo "    direct_url.json: $(cut -c1-80 .venv/lib/python*/site-packages/six-1.16.0.dist-info/direct_url.json)"; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -v '^$' $w/$tag.log | tail -2 | tr '\n' ' ' | cut -c1-150)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:300])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:500])
"; }
run first-sync $UV pip sync --python $PY $LOCK
cp $LOCK $w/lock.orig
echo "== $label $($UV --version) $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
diff $w/lock.orig $LOCK | head -12 | sed 's/^/    | /' | cut -c1-200
cp $LOCK $w/lock.pinned
run sync-after-scan $UV pip sync --python $PY $LOCK
run install-r-after-scan $UV pip install --python $PY -r $LOCK
echo "  -- a new environment on the pinned lock"
$UV venv -q .venv --python 3.12 --clear 2>/dev/null || { rm -rf .venv; $UV venv -q .venv --python 3.12; }
run fresh-sync-after-scan $UV pip sync --python $PY $LOCK
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s $LOCK $w/lock.orig && echo "  $LOCK: byte for byte" || { echo "  $LOCK: DIFFERS"; diff $w/lock.orig $LOCK | head -8; }
six
run sync-after-undo $UV pip sync --python $PY $LOCK
run install-r-after-undo $UV pip install --python $PY -r $LOCK
run sync-reinstall-pkg $UV pip sync --python $PY --reinstall-package six $LOCK
