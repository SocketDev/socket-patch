#!/bin/bash
# usage: modes.sh <label> <hosted|vendored> [rollback|revert|remove]
#   env: ROWS_HOME (holds sp-main), PDM (the pdm binary), PORT (8473),
#        CACHE=true|false (install.cache; false is the control), METHOD=symlink|hardlink (install.cache_method),
#        ORDER=warm (the project installs the upstream build before the scan; default) | cold (the scan first)
# PDM's `install.cache` unpacks a wheel into `<cache>/packages/<wheel file name>.cache` and links the
# environment's files to it; a directory that exists is reused unread. A hosted or vendored patched wheel
# keeps the registry's file name. These rows ask which build each install lands: in the patched project (A),
# in a new environment of it, and in a second project (B) on the same cache that was never scanned.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; PDM=${PDM:?}
CACHE=${CACHE:-true}; METHOD=${METHOD:-symlink}; ORDER=${ORDER:-warm}
w=$S/pdmmodes/$label-$mode-$undo; rm -rf $w; mkdir -p $w/A $w/B $w/home
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache PDM_CACHE_DIR=$w/pdmcache PDM_CHECK_UPDATE=0 PDM_IGNORE_SAVED_PYTHON=1 HOME=$w/home
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
NP="env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy -u HTTP_PROXY -u http_proxy"
mk() { # mk <dir>: a PDM project that requires six==1.16.0
  cd $w/$1
  printf '[project]\nname = "demo%s"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[tool.pdm]\ndistribution = false\n' "$1" > pyproject.toml
  $PDM config -l install.cache $CACHE > $w/config-$1.log 2>&1; $PDM config -l install.cache_method $METHOD >> $w/config-$1.log 2>&1
  uv venv -q .venv --python 3.12
  $PDM lock > $w/lock-$1.log 2>&1 || { echo "pdm lock failed in $1"; tail -3 $w/lock-$1.log; exit 1; }
}
six() { # which build the environment of the current directory imports, and what kind of file it is
  local f; f=$(.venv/bin/python -c 'import six; print(six.__file__)' 2>/dev/null) || { echo "      six: NOT INSTALLED"; return; }
  local kind=file; [ -L "$f" ] && kind="link -> $(readlink "$f" | sed "s|$w/||")"; [ "$kind" = file ] && [ "$(stat -c %h "$f")" -gt 1 ] && kind="hard link ($(stat -c %h "$f") names)"
  grep -q 'socket-patched' "$f" && echo "      six: PATCHED ($kind)" || echo "      six: upstream ($kind)"
}
run() { # run <tag> <command...>: proxied first (PyPI), then without the proxy (the stand-in on loopback)
  local tag=$1; shift; "$@" > $w/$tag.log 2>&1; local rc=$?
  if [ $rc -ne 0 ]; then $NP "$@" > $w/$tag.log 2>&1; rc=$?; fi
  echo "    $tag: exit $rc $(grep -v '^$' $w/$tag.log | tail -1 | cut -c1-150)"; six
}
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:${DETAIL:-260}])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:${DETAIL:-260}])
if e.get('error'): print('    E', e.get('error'))
"; }
cachedir() { local d=$PDM_CACHE_DIR/packages/six-1.16.0-py2.py3-none-any.whl.cache; if [ -d $d ]; then grep -q socket-patched $d/six.py && echo "    the cache's six.py: PATCHED" || echo "    the cache's six.py: upstream"; else echo "    the cache: no six directory"; fi; }
vex() { $SP vex --json $API --product pkg:pypi/demo@0.1.0 --output $w/vex-$1.json > $w/vex-$1.out 2> $w/vex-$1.err; echo "    vex: exit $? $(python3 -c "
import json; d=json.load(open('$w/vex-$1.json')); print([(s.get('status'), s.get('vulnerability',{}).get('name')) for s in d.get('statements',[])])" 2>&1 | tail -1 | cut -c1-200)"; summ $w/vex-$1.out 2>/dev/null | grep -v '^  status' | head -6; }

echo "== $label: $($PDM --version), install.cache=$CACHE, cache_method=$METHOD, $mode, order=$ORDER"
mk A; cp pdm.lock $w/lock.orig
if [ $ORDER = warm ]; then echo "  A, before the scan"; run A-first-install $PDM install; cachedir; fi
echo "  A: scan --mode $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  exit $?"; summ $w/scan.json
cmp -s pdm.lock $w/lock.orig && echo "  pdm.lock: UNCHANGED by the scan" || echo "  pdm.lock: pinned ($(grep -c -e '127.0.0.1' -e '.socket/vendor' pdm.lock) lines name the patch)"
run A-install-after-scan $PDM install
run A-sync-after-scan $PDM sync
run A-sync-reinstall $PDM sync --reinstall
cachedir
vex A1
echo "  A: a second scan"
$SP scan --mode $mode --yes --json $API > $w/scan2.json 2> $w/scan2.err; echo "  exit $?"; summ $w/scan2.json
echo "  A: a new environment on the pinned lock"
rm -rf .venv; uv venv -q .venv --python 3.12
run A-new-environment $PDM install
vex A2
echo "  B: a second project on the same cache, never scanned"
mk B
run B-install $PDM install
run B-sync-reinstall $PDM sync --reinstall
echo "  B's RECORD row: $(grep '^six.py,' .venv/lib/python3.12/site-packages/six-1.16.0.dist-info/RECORD 2>/dev/null | cut -c1-80)"
git -C $w/B status --short 2>/dev/null | head -3; ls -a $w/B | tr '\n' ' '; echo
cd $w/A
echo "  A: the undo ($undo)"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; DETAIL=420 summ $w/undo.json
cmp -s pdm.lock $w/lock.orig && echo "  pdm.lock: byte for byte" || echo "  pdm.lock: DIFFERS from the original"
run A-sync-after-undo $PDM sync
run A-sync-reinstall-after-undo $PDM sync --reinstall
cachedir
if [ -n "$CLEAR" ]; then echo "  pdm cache clear packages, then the remedy again"; $PDM cache clear packages > $w/clear.log 2>&1; echo "    exit $? $(tail -1 $w/clear.log | cut -c1-120)"; run A-sync-reinstall-after-clear $PDM sync --reinstall; cachedir; fi
