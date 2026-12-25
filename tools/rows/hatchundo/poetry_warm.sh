#!/bin/bash
# usage: poetry_warm.sh <label> <hosted|vendored> [rollback|revert|remove]   env: POETRY (default poetry), PORT (8473), FRESH=1 (a new
#   environment after the scan: Poetry before 1.4 keeps the upstream build through the pin), NOPKGMODE=1 (Poetry 1.x
#   before `package-mode`), SYNC=1 (`poetry sync` at the end)
# A Poetry project: install, the scan, `poetry install` over the environment that holds the upstream
# build, the undo, `poetry install` over the environment that holds the patched build.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; P=${POETRY:-poetry}
w=$S/poetry/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 POETRY_VIRTUALENVS_IN_PROJECT=true POETRY_CACHE_DIR=$w/pcache PIP_DISABLE_PIP_VERSION_CHECK=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
printf '[tool.poetry]\nname = "demo"\nversion = "0.1.0"\ndescription = ""\nauthors = ["x <x@x.example>"]\npackage-mode = false\n\n[tool.poetry.dependencies]\npython = ">=3.9"\nsix = "1.16.0"\nidna = "3.7"\n' > pyproject.toml
[ -n "$NOPKGMODE" ] && sed -i '/^package-mode/d' pyproject.toml
git init -q . 2>/dev/null
$P lock -q > $w/lock.log 2>&1 || { echo "lock failed: $(tail -3 $w/lock.log)"; exit 1; }
Q='import six; s=open(six.__file__).read(); print("six: "+("PATCHED" if "socket-patched" in s else "upstream"))'
six() { .venv/bin/python -c "$Q" 2>/dev/null | sed 's/^/    /' || echo "    six: NOT INSTALLED"; }
run() { local tag=$1; shift; "$@" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -v '^$' $w/$tag.log | grep -i 'six\|No dependencies\|operations' | tail -2 | tr '\n' ' ' | cut -c1-170)"; six; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:${DETAIL:-300}])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:${DETAIL:-300}])
"; }
echo "== $label $($P --version) $mode"
run first-install $P install --no-root
cp poetry.lock $w/lock.orig
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
run install-after-scan $P install --no-root
[ -n "$FRESH" ] && { echo "  -- a new environment on the pinned lock"; rm -rf .venv; run fresh-install-after-scan $P install --no-root; }
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
esac; echo "  exit $rc"; summ $w/undo.json
cmp -s poetry.lock $w/lock.orig && echo "  poetry.lock: byte for byte" || { echo "  poetry.lock: DIFFERS"; diff $w/lock.orig poetry.lock | head -8; }
run install-after-undo $P install --no-root
run install-after-undo-again $P install --no-root
[ -n "$SYNC" ] && run sync-after-undo $P sync --no-root
true
