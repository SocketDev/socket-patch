#!/bin/bash
# usage: pipenv_warm.sh <label> <default|develop|named|both> <hosted|vendored> [rollback|revert|remove]
# The undo of a Pipfile.lock pin over the virtualenv that installed it, and
# the remedy the undo's reinstall advisory prints, run verbatim.
# ROWS_HOME holds sp-main; PIPENV is the binary; the patch service is
# ../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six 1.16.0 six.py.
# REMEDY=clean runs the advisory's second command (`pipenv --rm && ...`).
# PYV=<x.y> is the Pipfile's python_version (3.12; this sandbox holds 3.13 alone).
S=${ROWS_HOME:?}; label=$1; shape=$2; mode=$3; undo=${4:-rollback}; PORT=${PORT:-8473}
PIPENV=${PIPENV:-pipenv}
w=$S/py/$label-$shape-$mode-$undo; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
export PIPENV_VENV_IN_PROJECT=1 PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_NOSPIN=1 PIPENV_YES=1 PIPENV_CACHE_DIR=$w/pipenvcache
export PIP_CACHE_DIR=$w/pipcache NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
unset VIRTUAL_ENV
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PY=.venv/bin/python
PROBE='
import importlib.util as u
def state(n):
    s = u.find_spec(n)
    if s is None: return "NOT INSTALLED"
    if n != "six": return "installed"
    return "PATCHED" if "socket-patched" in open(s.origin).read() else "upstream"
print("    six: %s; idna: %s; packaging: %s" % (state("six"), state("idna"), state("packaging")))'
head='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n'
tail='\n[requires]\npython_version = "'${PYV:-3.12}'"\n'
case $shape in
  default) printf "$head"'[packages]\nidna = "==3.7"\nsix = "==1.16.0"\n\n[dev-packages]\npackaging = "==24.0"\n'"$tail" > Pipfile; SYNC="sync --dev";;
  develop) printf "$head"'[packages]\nidna = "==3.7"\n\n[dev-packages]\nsix = "==1.16.0"\npackaging = "==24.0"\n'"$tail" > Pipfile; SYNC="sync --dev";;
  named)   printf "$head"'[packages]\nidna = "==3.7"\n\n[dev-packages]\npackaging = "==24.0"\n\n[tests]\nsix = "==1.16.0"\n'"$tail" > Pipfile; SYNC='sync --categories "packages dev-packages tests"';;
  both)    printf "$head"'[packages]\nidna = "==3.7"\nsix = "==1.16.0"\n\n[dev-packages]\nsix = "==1.16.0"\npackaging = "==24.0"\n'"$tail" > Pipfile; SYNC="sync --dev";;
esac
six() { $PY -c "$PROBE" 2>/dev/null || echo "    no virtualenv"; }
run() { local tag=$1; shift; bash -c "$*" > $w/$tag.log 2>&1; echo "  $tag [$*]: exit $? $(grep -v '^$' $w/$tag.log | tail -1 | cut -c1-110)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:900])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:1200])
"; }
# The first backticked command of a warning's remedy, or with REMEDY=clean the `pipenv --rm ...` one.
remedy() { python3 -c "
import json,re,sys
e=json.load(open('$1')); want='$2'
texts=[w.get('detail') or '' for w in e.get('warnings',[]) if '$3' in (w.get('code') or '')]
texts+=[(ev.get('reason') or '') for ev in e.get('events',[]) if '$3' in (ev.get('errorCode') or '')]
for t in texts:
    for c in re.findall(r'\x60([^\x60]+)\x60', t):
        if (want=='clean' and c.startswith('pipenv --rm')) or (want!='clean' and c.startswith('pipenv run pip uninstall')):
            print(c); sys.exit()
"; }
echo "== $label $shape $mode ($($PIPENV --version))"
$PIPENV lock > $w/lock.log 2>&1 || { echo "  pipenv lock failed"; tail -5 $w/lock.log; exit 1; }
python3 -c "
import json; l=json.load(open('Pipfile.lock'))
print('  lock sections:', {k: sorted(v) for k,v in l.items() if k!='_meta'})"
run first-install "$PIPENV $SYNC"
cp Pipfile.lock $w/lock.orig
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
run plain-sync-after-scan "$PIPENV $SYNC"
cmd=$(remedy $w/scan.json "$REMEDY" stale_install)
if [ -n "$cmd" ]; then run scan-remedy "${cmd//pipenv /$PIPENV }"; else echo "  (the scan printed no stale-install remedy: recreating the virtualenv)"; rm -rf .venv; run fresh-install "$PIPENV $SYNC"; fi
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err;;
esac; echo "  exit $?"; summ $w/undo.json
cmp -s Pipfile.lock $w/lock.orig && echo "  Pipfile.lock: byte for byte" || { echo "  Pipfile.lock: DIFFERS"; diff $w/lock.orig Pipfile.lock | head -8; }
run plain-sync-after-undo "$PIPENV $SYNC"
cmd=$(remedy $w/undo.json "$REMEDY" pypi_reinstall_required)
if [ -n "$cmd" ]; then echo "  the undo's remedy, verbatim: $cmd"; run undo-remedy "${cmd//pipenv /$PIPENV }"; else echo "  (the undo printed no remedy)"; fi
