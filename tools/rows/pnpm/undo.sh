#!/bin/bash
# usage: undo.sh <label> <seq-dir> <port> <pkg>...   after seq.sh: each undo from the newer-patch state, with every binary in $BINS
# <seq-dir> is the seq.sh directory whose proj-at-newer is the start (e.g. seq-8473-main). Starts its own hapi.py (HAPI_SEED=1).
# PN is the pnpm of the frozen installs (default: the one on PATH). INPLACE=1 runs every row in the seq-dir's own proj
# and installs there: a 5.4 or 6.0 lock holds the override as an absolute path, so only that directory installs it frozen.
S=${ROWS_HOME:?a work dir holding the binaries named in BINS}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; seq=$2; PORT=$3; shift 3; PKGS="$@"; BINS=${BINS:-sp-main sp-fix}; DEP=${DEP:-pkg:npm/has-flag@4.0.0}; PARENT=${PARENT:-pkg:npm/supports-color@7.2.0}
d=$S/tar/$label; NEWER=$d/$seq/proj-at-newer; W=$d/undo-$PORT; rm -rf $W; mkdir -p $W
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
HAPI_SEED=1 python3 $HERE/../hapi.py $PORT $W/hapi.log $PKGS > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 60); do [ "$(wc -l < $W/hapi.out)" -ge $(echo $PKGS | wc -w) ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:200])
"; }
left() { echo "    files: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | grep -v '\.git' | tr '\n' ' ')"; }
run() { local bin=$1 name=$2; shift 2; $S/$bin "$@" --json $API > $W/$name.json 2>$W/$name.err; echo "   [$bin] $* -> exit $?"; summ $W/$name.json; left; }
frozen() { local at=$W/fz; rm -rf $W/fz $W/fz-store; if [ -n "$INPLACE" ]; then at=$PWD; rm -rf node_modules; else mkdir $W/fz; (tar cf - --exclude=node_modules . | (cd $W/fz && tar xf -)); fi; (cd $at && ${PN:-pnpm} install --frozen-lockfile --store-dir $W/fz-store --config.virtualStoreType=project > $W/fz-$1.log 2>&1; echo "    frozen install${INPLACE:+ in place}: exit $?"; grep -m2 ERR_PNPM $W/fz-$1.log | cut -c1-240; for f2 in $(find node_modules -path "*node_modules/*/index.js" 2>/dev/null | xargs grep -l 'socket-patched' 2>/dev/null | head -8); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); rm -rf node_modules; }
start() { local p=$W/p; [ -n "$INPLACE" ] && p=$d/$seq/proj; cd /; rm -rf $p; cp -r $NEWER $p; cd $p; }
for bin in $BINS; do
  echo "== $bin: rollback from the newer state"; start; run $bin rb-$bin rollback --yes; run $bin rbc-$bin vendor --check
  echo "== $bin: remove the dependency, check, a frozen install"; start; run $bin rm1-$bin remove $DEP --yes; run $bin rm1c-$bin vendor --check; frozen dep-$bin
  echo "== $bin: remove the dependent first (#2960), a frozen install, then the dependency, then the rest"; start
  run $bin rmd1-$bin remove $PARENT --yes; frozen parent-$bin; run $bin rmd2-$bin remove $DEP --yes; run $bin rmd3-$bin vendor --revert --yes; frozen end-$bin
  echo "== $bin: over what the first binary's vendor --revert leaves"; start; $S/${BINS%% *} vendor --revert --yes --json $API > $W/lo0.json 2>&1; left
  run $bin lo-check-$bin vendor --check; run $bin lo-rev-$bin vendor --revert --yes
  echo "== $bin: a dry run writes nothing"; start; find . -type f -not -path './node_modules/*' | sort | xargs sha256sum > $W/before.sum
  run $bin dry-$bin vendor --revert --dry-run --yes; find . -type f -not -path './node_modules/*' | sort | xargs sha256sum > $W/after.sum; cmp -s $W/before.sum $W/after.sum && echo "    tree unchanged" || echo "    TREE CHANGED"
done
kill $HPID 2>/dev/null
