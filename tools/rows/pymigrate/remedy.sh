#!/bin/bash
# remedy.sh <stuck-project-dir> <port>   (a project flavor.sh left: e.g. $ROWS_HOME/pymigrate/vendored-po-to-uv)
# From a copy of the stuck project each time: every command a user might try to
# clear a vendored entry whose first lock is gone, then `rollback --yes` and the
# ledger. NEWER=1 adds a second stand-in with another uuid (a newer patch).
set -u
R=${ROWS_HOME:?}; HERE=$(cd "$(dirname "$0")" && pwd); src=$1; PORT=$2; SP=$R/sp-main; PKG=idna; VER=3.6; MEMBER=idna/core.py
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
serve() { [ -n "${HPID:-}" ] && kill $HPID 2>/dev/null && sleep 1; PYAPI_UUID=$1 PYAPI_MARKER=$2 python3 $HERE/../pypi/pyapi.py $PORT $src/api2.log $(ls $src/wheels/$PKG-$VER-*.whl) $PKG $VER $MEMBER > $src/api2.out 2>&1 & HPID=$!; sleep 1.5; }
trap 'kill $HPID 2>/dev/null' EXIT
serve a0000000-1111-4111-8111-000000000000 $'\n# socket-patched\n'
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
for f in ('pyproject.toml','poetry.lock','pdm.lock','uv.lock','requirements.txt'):
    if os.path.exists(f):
        t=open(f).read(); names.append('%s:%d' % (f,t.count('.socket/vendor/pypi/')+t.count('/patch/pypi/')))
art=os.path.isdir('.socket/vendor/pypi') and sorted(d[:8] for d in os.listdir('.socket/vendor/pypi'))
print('      ledger:', ' | '.join(led) or 'none'); print('      files naming the patch:', ' '.join(names), '| artifact:', art or 'none')
PY
}
out() { head -c 1500 | tr '\n' ' ' | sed 's/  */ /g' | cut -c1-${2:-520}; echo; }
try() { local label=$1; shift; rm -rf $src/try; cp -a $src/proj $src/try; cd $src/try; echo "== $label"
  for cmd in "$@"; do eval "$cmd" > $src/try.out 2>&1; echo "    $cmd -> exit $?"; grep -v 'api-token does not look\|Got: tok\|^$' $src/try.out | sed "s#$API##" | out; done
  $SP rollback --yes $API > $src/try.out 2>&1; echo "    then rollback --yes -> exit $?"; grep -v 'api-token does not look\|Got: tok\|^$' $src/try.out | out x 300; state; }
try "repair" "$SP repair $API"
try "repair --offline" "$SP repair --offline"
try "scan --mode vendored --prune" "$SP scan --mode vendored --prune --yes $API"
try "a hosted takeover" "$SP scan --mode hosted --yes $API"
try "vendor (the check's remedy)" "$SP vendor $API"
try "the deleted lock put back" "cp $src/first-lock.bak \$(basename \$(cat $src/first-lock.name)) 2>&1"
try "the stale record deleted from state.json by hand" "python3 -c \"
import json
p='.socket/vendor/state.json'; s=json.load(open(p))
for e in s['entries'].values(): e['wiring']=[r for r in e['wiring'] if __import__('os').path.exists(r['file'])]
json.dump(s,open(p,'w'),indent=2)\""
if [ -n "${NEWER:-}" ]; then
  serve a0000001-1111-4111-8111-000000000001 $'\n# socket-patched again\n'
  try "a newer patch of the same release (another uuid)" "$SP scan --mode vendored --yes $API"
fi
