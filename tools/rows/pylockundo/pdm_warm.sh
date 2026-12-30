#!/bin/bash
# usage: pdm_warm.sh <label> <hosted|vendored> [rollback|revert|remove]   env: PDM (the pdm binary), PORT (8473),
#   FORMAT=pdm (the control: the same project locked as pdm.lock), UVREMEDY=1 (uv's reinstall before PDM's), PYV=<x.y> (the Python of the environments, 3.12)
# A PDM project that locks in PEP 751 format (`pdm config -l lock.format pylock`): `pdm lock` writes
# pylock.toml, `pdm install` / `pdm sync` read it. The scan, an install over the environment that holds the
# upstream build, a new environment from the pinned lock, `vex`, `pdm lock --check`, the undo, the installs again.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; PDM=${PDM:?}
w=$S/pdm/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj $w/home; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache PDM_CACHE_DIR=$w/pdmcache PDM_CHECK_UPDATE=0 PDM_IGNORE_SAVED_PYTHON=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0", "idna==3.7"]\n\n[tool.pdm]\ndistribution = false\n' > pyproject.toml
FORMAT=${FORMAT:-pylock}
if [ "$FORMAT" = pylock ]; then $PDM config -l lock.format pylock > $w/config.log 2>&1 || { echo "pdm config failed"; cat $w/config.log; exit 1; }; fi
uv venv -q .venv --python ${PYV:-3.12}
$PDM lock > $w/lock.log 2>&1; echo "  pdm lock: exit $? $(tail -1 $w/lock.log | cut -c1-120)"; ls
PY=.venv/bin/python
six() { $PY -c 'import six; s=open(six.__file__).read(); print("      six: "+("PATCHED" if "socket-patched" in s else "upstream"))' 2>/dev/null || echo "      six: NOT INSTALLED"; }
NP="env -u HTTPS_PROXY -u https_proxy -u ALL_PROXY -u all_proxy -u HTTP_PROXY -u http_proxy"
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "    $tag: exit $? $(grep -v '^$' $w/$tag.log | tail -2 | tr '\n' ' ' | cut -c1-230)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:500])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:700])
if e.get('error'): print('    E', e.get('error'))
"; }
LOCK=pylock.toml; [ "$FORMAT" = pylock ] || LOCK=pdm.lock; [ -f $LOCK ] || { echo "no $LOCK written"; exit 1; }
cp $LOCK $w/lock.orig
run first-install $PDM install
echo "== $label $($PDM --version) $mode"
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
if cmp -s $LOCK $w/lock.orig; then echo "  $LOCK: UNCHANGED by the scan"; else echo "  $LOCK: pinned"; diff $w/lock.orig $LOCK | grep '^[<>]' | head -14 | sed 's/^/    | /' | cut -c1-200; fi
git status --short 2>/dev/null | head; ls -a | tr '\n' ' '; echo
cp $LOCK $w/lock.pinned
run install-after-scan $NP $PDM install
run sync-after-scan $NP $PDM sync
run sync-clean-after-scan $NP $PDM sync --clean
run lock-check $PDM lock --check
echo "  -- a new environment on the pinned lock"
rm -rf .venv; uv venv -q .venv --python ${PYV:-3.12}
$PDM install > $w/fresh-proxied.log 2>&1; run fresh-install-after-scan $NP $PDM install
cmp -s $LOCK $w/lock.pinned || { echo "  $LOCK: CHANGED by pdm after the scan"; diff $w/lock.pinned $LOCK | grep '^[<>]' | head -8 | sed 's/^/    | /' | cut -c1-200; }
$SP vex --json $API --product pkg:pypi/demo@0.1.0 --output $w/vex.json > $w/vex.out 2> $w/vex.err; echo "  vex exit $?: $(python3 -c "
import json; d=json.load(open('$w/vex.json')); print([(s.get('status'), [sp.get('@id') for p in s.get('products',[]) for sp in p.get('subcomponents',[])][:3]) for s in d.get('statements',[])])" 2>&1 | cut -c1-300)"; summ $w/vex.out 2>/dev/null | head -8
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
  none)     echo '{}' > $w/undo.json;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s $LOCK $w/lock.orig && echo "  $LOCK: byte for byte" || { echo "  $LOCK: DIFFERS from the original"; diff $w/lock.orig $LOCK | grep '^[<>]' | head -8 | sed 's/^/    | /' | cut -c1-200; }
six
run install-after-undo $PDM install
run sync-after-undo $PDM sync
if [ -n "$UVREMEDY" ]; then run uv-pip-sync-reinstall-package uv pip sync --python $PY --reinstall-package six $LOCK; echo "      installed: $(uv pip list --python $PY 2>/dev/null | tail -n +3 | tr -s " " | tr "\n" ";")"; fi
run sync-reinstall-after-undo $PDM sync --reinstall
