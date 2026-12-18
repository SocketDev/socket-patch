#!/bin/bash
# usage: addsince.sh <label> <pnpm-bin> <port>   env: PKG (has-flag@4.0.0), ADD (the same), BINS (sp-main), NONEWER, SETTLE
# A direct dependency added after vendoring, then a newer patch, then each undo (L913, L909 with the real tool).
# vendored scan of $PKG (a transitive dependency of the mk.sh project); `pnpm add $ADD`, which makes it a direct
# dependency through the override; a newer patch of the same release; then, with each binary in $BINS, from that
# state: `vendor --revert`, `rollback`, `remove`, each compared with the same `pnpm add` made to the unpatched
# project and followed by a frozen install in a fresh copy. NONEWER=1 skips the newer patch (the control).
# `pnpm add` leaves the registry entry beside the vendored one, a lock its own frozen install rejects; SETTLE=1 runs
# the plain `pnpm install` that moves the new dependency onto the tarball before going on. INPLACE=1 installs in the
# row's own directory (a 5.4 or 6.0 lock holds the override as an absolute path).
S=${ROWS_HOME:?a work dir holding the binaries named in BINS; projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; PORT=$3; PKG=${PKG:-has-flag@4.0.0}; ADD=${ADD:-$PKG}; BINS=${BINS:-sp-main}
d=$S/tar/$label; w=$d/addsince-$PORT${NONEWER:+-nonewer}${SETTLE:+-settled}; rm -rf $w; mkdir -p $w/proj $w/ref
for t in proj ref; do (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/$t && tar xf -); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PNF="--store-dir $d/store --config.virtualStoreType=project"
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; HAPI_SEED=$1 python3 $HERE/../hapi.py $PORT $w/hapi.log $PKG > $w/hapi$1.out 2>&1 & HPID=$!; for i in $(seq 60); do [ "$(wc -l < $w/hapi$1.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:300])
"; }
left() { echo "    against the unpatched add: $(for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do [ -e $w/ref/$f ] || [ -e $f ] || continue; cmp -s $w/ref/$f $f && echo -n "$f same; " || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | tr '\n' ' ')"
  grep -n '\.socket/vendor' package.json pnpm-workspace.yaml pnpm-lock.yaml 2>/dev/null | cut -c1-210 | sed 's/^/      /' | head -8; }
frozen() { local at=$w/fz; rm -rf $w/fz $w/fz-store; if [ -n "$INPLACE" ]; then at=$PWD; rm -rf node_modules; else mkdir $w/fz; (tar cf - --exclude=node_modules . | (cd $w/fz && tar xf -)); fi; (cd $at && $PN install --frozen-lockfile --store-dir $w/fz-store --config.virtualStoreType=project > $w/fz-$1.log 2>&1; echo "    frozen install: exit $?"; grep -m2 'ERR_PNPM\|ENOENT' $w/fz-$1.log | cut -c1-260
  for f2 in $(find node_modules -path "*node_modules/${PKG%@*}/index.js" 2>/dev/null | head -2); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); }
run() { local bin=$1 name=$2; shift 2; $S/$bin "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "   [$bin] $* -> exit $?"; summ $w/$name.json; left; }
echo "== $label ($($PN --version)): $PKG vendored, then pnpm add $ADD${NONEWER:+, no newer patch}"
(cd $w/ref && $PN add $ADD $PNF > $w/ref-add.log 2>&1; echo " the unpatched add: exit $?")
cd $w/proj; serve 0
$S/${BINS%% *} scan --mode vendored --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
$PN install $PNF > $w/inst.log 2>&1; echo " install after vendoring: exit $?"
$PN add $ADD $PNF > $w/add.log 2>&1; echo " pnpm add $ADD: exit $?"; grep -m3 'ERR_PNPM' $w/add.log | cut -c1-300
if [ -n "$SETTLE" ]; then $PN install --no-frozen-lockfile $PNF > $w/settle.log 2>&1; echo " pnpm install after the add: exit $?"; (cd $w/ref && $PN install --no-frozen-lockfile $PNF > $w/ref-settle.log 2>&1); fi
echo " what pnpm wrote for it:"; grep -n "${PKG%@*}" package.json | cut -c1-200 | sed 's/^/    /'; grep -n -B1 -A2 "^  *${PKG%@*}:" pnpm-lock.yaml | cut -c1-200 | sed 's/^/    /' | head -24
$S/${BINS%% *} vendor --check --json $API > $w/c1.json 2>&1; echo " vendor --check exit $?"; summ $w/c1.json
if [ -z "$NONEWER" ]; then serve 1
  $S/${BINS%% *} scan --mode vendored --yes --json $API > $w/s2.json 2>$w/s2.err; echo " newer patch scan exit $?"; summ $w/s2.json
  $S/${BINS%% *} vendor --check --json $API > $w/c2.json 2>&1; echo " vendor --check exit $?"; summ $w/c2.json; frozen newer
fi
rm -rf node_modules; rm -rf $w/at-newer; cp -r $w/proj $w/at-newer
python3 - <<P
import json
st=json.load(open('.socket/vendor/state.json'))
for purl,e in (st.get('entries') or st).items() if isinstance(st,dict) else []:
    if not isinstance(e,dict) or 'wiring' not in e: continue
    print(' ledger',purl,e.get('uuid'))
    for r in e['wiring']:
        print('   ',r.get('file'),r.get('kind'),r.get('key'),'original:',json.dumps(r.get('original'))[:110])
P
start() { local p=$w/p; [ -n "$INPLACE" ] && p=$w/proj; cd /; rm -rf $p; cp -r $w/at-newer $p; cd $p; rm -rf node_modules; }
for bin in $BINS; do
  echo "== $bin: vendor --revert"; start; run $bin rev-$bin vendor --revert --yes; frozen rev-$bin
  [ -d .socket/vendor ] && { run $bin rev2-$bin vendor --revert --yes; run $bin revc-$bin vendor --check; }
  echo "== $bin: rollback"; start; run $bin rb-$bin rollback --yes; frozen rb-$bin; run $bin rbc-$bin vendor --check
  echo "== $bin: remove"; start; run $bin rm-$bin remove pkg:npm/$PKG --yes; frozen rm-$bin
  echo "== $bin: a dry run writes nothing"; start; find . -type f -not -path './node_modules/*' | sort | xargs sha256sum > $w/before.sum
  run $bin dry-$bin vendor --revert --dry-run --yes; find . -type f -not -path './node_modules/*' | sort | xargs sha256sum > $w/after.sum; cmp -s $w/before.sum $w/after.sum && echo "    tree unchanged" || echo "    TREE CHANGED"
done
kill $HPID 2>/dev/null
