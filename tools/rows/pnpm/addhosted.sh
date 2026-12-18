#!/bin/bash
# usage: addhosted.sh <label> <pnpm-bin> <port>   env: PKG (has-flag@4.0.0), ADD (the same), BINS (sp-main), SETTLE
# addsince.sh in hosted mode (#2961's "not run"): a hosted scan of $PKG (a transitive dependency of the mk.sh
# project), the install it asks for, `pnpm add $ADD`, the frozen install in a fresh copy, `vex`, a re-scan in a
# copy, then each undo (`rollback`, `remove`) compared with the same add made to the unpatched project, a frozen
# install after each. SETTLE=1 runs a plain `pnpm install` after the add.
S=${ROWS_HOME:?a work dir holding the binaries named in BINS; projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; PORT=$3; PKG=${PKG:-has-flag@4.0.0}; ADD=${ADD:-$PKG}; BINS=${BINS:-sp-main}
d=$S/tar/$label; w=$d/addhosted-$PORT${SETTLE:+-settled}; rm -rf $w; mkdir -p $w/proj $w/ref
for t in proj ref; do (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/$t && tar xf -); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PNF="--store-dir $d/store --config.virtualStoreType=project"
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') not in ('applied','downloaded','verified','removed'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:300])
for wv in e.get('warnings',[]): print('      W',wv.get('code'),(wv.get('detail') or '')[:300])
"; }
left() { echo "    against the unpatched add: $(for f in package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc; do [ -e $w/ref/$f ] || [ -e $f ] || continue; cmp -s $w/ref/$f $f && echo -n "$f same; " || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | tr '\n' ' ')"
  grep -n "127.0.0.1:$PORT" package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc 2>/dev/null | cut -c1-200 | sed 's/^/      /' | head -8; }
frozen() { rm -rf $w/fz $w/fz-store; mkdir $w/fz; (tar cf - --exclude=node_modules . | (cd $w/fz && tar xf -)); (cd $w/fz && $PN install --frozen-lockfile --store-dir $w/fz-store --config.virtualStoreType=project > $w/fz-$1.log 2>&1; echo "    frozen install: exit $?"; grep -m2 'ERR_PNPM\|ENOENT' $w/fz-$1.log | cut -c1-260
  for f2 in $(find node_modules -path "*node_modules/${PKG%@*}/index.js" 2>/dev/null | head -3); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); }
run() { local bin=$1 name=$2; shift 2; $S/$bin "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "   [$bin] $* -> exit $?"; summ $w/$name.json; left; }
python3 $HERE/../hapi.py $PORT $w/hapi.log $PKG > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ "$(wc -l < $w/hapi.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1
echo "== $label ($($PN --version)): $PKG pinned by a hosted scan, then pnpm add $ADD"
(cd $w/ref && $PN add $ADD $PNF > $w/ref-add.log 2>&1; echo " the unpatched add: exit $?"; rm -rf node_modules)
cd $w/proj
$S/${BINS%% *} scan --mode hosted --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
$PN install $PNF > $w/inst.log 2>&1; echo " install after the scan: exit $?"
$PN add $ADD $PNF > $w/add.log 2>&1; echo " pnpm add $ADD: exit $?"; grep -m3 'ERR_PNPM' $w/add.log | cut -c1-300
if [ -n "$SETTLE" ]; then $PN install --no-frozen-lockfile $PNF > $w/settle.log 2>&1; echo " pnpm install after the add: exit $?"; (cd $w/ref && $PN install --no-frozen-lockfile $PNF > $w/ref-settle.log 2>&1; rm -rf node_modules); fi
echo " what pnpm wrote for it:"; grep -n "${PKG%@*}" package.json pnpm-workspace.yaml 2>/dev/null | cut -c1-200 | sed 's/^/    /'; grep -n -A3 "^  *${PKG%@*}[@:]" pnpm-lock.yaml | cut -c1-200 | sed 's/^/    /' | head -30
rm -rf node_modules; frozen added
$S/${BINS%% *} vex $API > $w/vex.json 2>$w/vex.err; echo " vex exit $?: $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no doc')") $(grep -v 'api-token\|Got: tok' $w/vex.err | head -3 | cut -c1-300)"
rm -rf $w/at-add; cp -r $w/proj $w/at-add
start() { cd /; rm -rf $w/p; cp -r $w/at-add $w/p; cd $w/p; }
for bin in $BINS; do
  echo "== $bin: a re-scan"; start; run $bin rescan-$bin scan --mode hosted --yes; frozen rescan-$bin
  echo "== $bin: rollback"; start; run $bin rb-$bin rollback --yes; frozen rb-$bin
  echo "== $bin: remove"; start; run $bin rm-$bin remove pkg:npm/$PKG --yes; frozen rm-$bin
  echo "== $bin: the re-scan, then rollback"; start; $S/$bin scan --mode hosted --yes --json $API > $w/rs2.json 2>&1; run $bin rsrb-$bin rollback --yes; frozen rsrb-$bin
done
kill $HPID 2>/dev/null
