#!/bin/bash
# usage: twolocks.sh <label> <hosted|vendored> [rollback|revert|remove]   env: UVBIN (default uv), PORT (8473), LOCKS
# A project with two PEP 751 locks, `pylock.toml` and `pylock.dev.toml` (uv export, the second with the dev
# group), both locking six 1.16.0: the scan, a new environment from each lock, `vex`, the undo, each lock again.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; UV=${UVBIN:-uv}
LOCKS=${LOCKS:-"pylock.toml pylock.dev.toml"}
w=$S/py2/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$w/uvcache
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0", "idna==3.7"]\n\n[dependency-groups]\ndev = ["iniconfig==2.0.0"]\n' > pyproject.toml
for l in $LOCKS; do
  case $l in
    pylock.toml) $UV export -q --format pylock.toml -o $l --no-emit-project --no-dev || exit 1;;
    *)           $UV export -q --format pylock.toml -o $l --no-emit-project --group dev || exit 1;;
  esac
done
rm -f uv.lock
[ -n "$GITINIT" ] && { git init -q . && git add -A && git -c user.name=t -c user.email=t@example.com commit -qm init; }
mkdir -p $w/orig; for l in $LOCKS; do cp $l $w/orig/$l; done
six() { local py=$1; $py -c 'import six; s=open(six.__file__).read(); print("      six: "+("PATCHED" if "socket-patched" in s else "upstream"))' 2>/dev/null || echo "      six: NOT INSTALLED"; }
fresh() { # fresh <tag> <lock>: a new environment installed from the lock
  local tag=$1 l=$2 v=$w/venv-$1-$2; rm -rf $v; $UV venv -q $v --python 3.12
  $UV pip sync --python $v/bin/python $l > $w/$tag-$l.log 2>&1; echo "    $tag, uv pip sync $l: exit $? $(grep -v '^$' $w/$tag-$l.log | tail -1 | cut -c1-140)"; six $v/bin/python; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:400])
    elif ev.get('files'): print('    files', ev.get('action'), ev.get('files'))
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:600])
if e.get('error'): print('    E', e.get('error'))
"; }
echo "== $label $($UV --version) $mode, locks: $LOCKS"
for l in $LOCKS; do fresh before $l; done
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
for l in $LOCKS; do
  if cmp -s $l $w/orig/$l; then echo "  $l: UNCHANGED by the scan"; else echo "  $l: pinned"; diff $w/orig/$l $l | grep '^[<>]' | head -6 | sed 's/^/    | /' | cut -c1-190; fi
done
mkdir -p $w/pinned; for l in $LOCKS; do cp $l $w/pinned/$l; done
for l in $LOCKS; do fresh after-scan $l; done
$SP list --json $API > $w/list.json 2>&1; echo "  list exit $?: $(python3 -c "
import json; e=json.load(open('$w/list.json')); print([ (ev.get('purl'), ev.get('action')) for ev in e.get('events',[])], [x.get('code') for x in e.get('warnings',[])])" 2>&1 | cut -c1-300)"
$SP vex --json $API --product pkg:pypi/demo@0.1.0 --output $w/vex.json > $w/vex.out 2> $w/vex.err; echo "  vex exit $?: $(python3 -c "
import json; d=json.load(open('$w/vex.json')); print([(s.get('status'), [p.get('@id') for p in s.get('products',[])][:2], [sp.get('@id') for p in s.get('products',[]) for sp in p.get('subcomponents',[])][:3]) for s in d.get('statements',[])])" 2>&1 | cut -c1-400)"; summ $w/vex.out 2>/dev/null | head -8
second=$($SP scan --mode $mode --yes --json $API 2>/dev/null | python3 -c "import json,sys; e=json.load(sys.stdin); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [x.get('code') for x in e.get('warnings',[])])" 2>&1 | cut -c1-300); echo "  second scan: $second"
for l in $LOCKS; do cmp -s $l $w/pinned/$l || echo "  $l: CHANGED by the second scan"; done
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
for l in $LOCKS; do cmp -s $l $w/orig/$l && echo "  $l: byte for byte" || { echo "  $l: DIFFERS from the original"; diff $w/orig/$l $l | grep '^[<>]' | head -6 | sed 's/^/    | /' | cut -c1-190; }; done
ls -d .socket/vendor 2>/dev/null && find .socket -type f | head -5
for l in $LOCKS; do fresh after-undo $l; done
