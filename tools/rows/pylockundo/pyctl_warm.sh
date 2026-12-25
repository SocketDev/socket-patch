#!/bin/bash
# usage: pyctl_warm.sh <label> <uvlock|requirements|script|pylock-pip> <hosted|vendored> [rollback|revert|remove]
# The controls and the other python-lock shapes for pylock_warm.sh.
S=${ROWS_HOME:?}; label=$1; shape=$2; mode=$3; undo=${4:-rollback}; PORT=${PORT:-8473}; UV=${UVBIN:-uv}
w=$S/py/$label-$shape-$mode-$undo; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PY=.venv/bin/python
PROBE='import six; s=open(six.__file__).read(); print("    six: "+("PATCHED" if "socket-patched" in s else "upstream"))'
case $shape in
  uvlock) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0", "idna==3.7"]\n' > pyproject.toml
     $UV lock -q; lock=uv.lock; inst() { $UV sync --python 3.12; }; six() { $PY -c "$PROBE" 2>/dev/null || echo "    six: NOT INSTALLED"; };;
  requirements) printf 'six==1.16.0\nidna==3.7\n' > requirements.txt; $UV venv -q .venv --python 3.12; $UV pip install -q --python $PY pip==24.0
     lock=requirements.txt; inst() { $PY -m pip install -r requirements.txt; }; six() { $PY -c "$PROBE" 2>/dev/null || echo "    six: NOT INSTALLED"; };;
  pylock-pip) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0", "idna==3.7"]\n' > pyproject.toml
     $UV export -q --format pylock.toml -o pylock.toml --no-emit-project; rm -f uv.lock; $UV venv -q .venv --python 3.12; $UV pip install -q --python $PY pip==${PIPV:-26.2.2}
     lock=pylock.toml; inst() { $PY -m pip install -r pylock.toml; }; six() { $PY -c "$PROBE" 2>/dev/null || echo "    six: NOT INSTALLED"; };;
  script) printf '# /// script\n# requires-python = ">=3.12"\n# dependencies = ["six==1.16.0", "idna==3.7"]\n# ///\n%s\n' "$PROBE" > tool.py
     $UV lock -q --script tool.py; lock=tool.py.lock; inst() { $UV run -q --python 3.12 --script tool.py; }; six() { :; };;
esac
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -v '^$' $w/$tag.log | tail -2 | tr '\n' ' ' | cut -c1-170)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:420])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:520])
"; }
echo "== $label $shape $mode ($($UV --version | cut -d' ' -f1-2))"
run first-install inst
cp $lock $w/lock.orig
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
run install-after-scan inst
if [ -n "$FRESH" ]; then rm -rf .venv; $UV venv -q .venv --python 3.12; [ $shape = requirements ] && $UV pip install -q --python $PY pip==24.0; [ $shape = pylock-pip ] && $UV pip install -q --python $PY pip==${PIPV:-26.2.2}; run fresh-install-after-scan inst; fi
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s $lock $w/lock.orig && echo "  $lock: byte for byte" || { echo "  $lock: DIFFERS"; diff $w/lock.orig $lock | head -8; }
run install-after-undo inst
run install-after-undo-again inst
