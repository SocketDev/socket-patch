#!/bin/bash
# usage: vltadd.sh <port>   env: PKG (ms@2.1.3), ADD (send@0.19.0), BINS (sp-main), NONEWER, VLT_JS
# addx.sh's NEWER row for vlt (L919's twin): a vendored scan of $PKG, `vlt install $ADD` (a dependent that reaches
# $PKG by another range), a newer patch, which ledger records hold an original, then each undo against the same
# install made to the unpatched project, a frozen install after each. ROWS_HOME holds the binaries and
# proj/vlt/proj (a project `vlt install --registry=https://registry.npmjs.org/` locked; registry.vlt.io is not
# reachable here). VLT_JS is vlt.js of `npm i vlt@<v>`.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); VLT="node ${VLT_JS:-$R/tools/node_modules/vlt/vlt.js}"
PORT=$1; PKG=${PKG:-ms@2.1.3}; ADD=${ADD:-send@0.19.0}; BINS=${BINS:-sp-main}
d=$R/proj/vlt; w=$d/add-$PORT${NONEWER:+-nonewer}; rm -rf $w; mkdir -p $w/proj $w/ref
for t in proj ref; do (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/$t && tar xf -); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$d/xdg-cache
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
REG="--registry=https://registry.npmjs.org/"
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok','vendor_artifact_kept'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:300])
"; }
left() { echo "    against the unpatched install: $(for f in package.json vlt-lock.json vlt.json; do [ -e $w/ref/$f ] || [ -e $f ] || continue; cmp -s $w/ref/$f $f && echo -n "$f same; " || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | tr '\n' ' ')"; }
frozen() { rm -rf $w/fz; mkdir $w/fz; (tar cf - --exclude=node_modules . | (cd $w/fz && tar xf -)); (cd $w/fz && $VLT install --frozen-lockfile $REG > $w/fz-$1.log 2>&1; echo "    frozen install: exit $?"; grep -m2 -i 'error\|ENOENT' $w/fz-$1.log | cut -c1-200
  for f2 in $(find -L node_modules -maxdepth 6 -path "*node_modules/${PKG%@*}/index.js" 2>/dev/null | head -3); do echo "      $(echo $f2 | sed 's#^node_modules/##' | cut -c1-90): $(head -1 $f2 | cut -c1-30)"; done); }
run() { local bin=$1 name=$2; shift 2; $R/$bin "$@" --json $API > $w/$name.json 2>$w/$name.err; echo "   [$bin] $* -> exit $?"; summ $w/$name.json; left; }
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; HAPI_SEED=$1 python3 $HERE/hapi.py $PORT $w/hapi.log $PKG > $w/hapi$1.out 2>&1 & HPID=$!; for i in $(seq 120); do [ "$(wc -l < $w/hapi$1.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1; }
ledger() { python3 -c "
import json
for purl,e in json.load(open('.socket/vendor/state.json'))['entries'].items():
    for r in e['wiring']: print('    ledger', e['uuid'][:8], r.get('file'), r.get('kind'), repr(r.get('key'))[:100], '| original:', 'yes' if r.get('original') not in (None, '') else 'NONE')"; }
echo "== vlt $($VLT --version): $PKG vendored, then vlt install $ADD"
(cd $w/ref && $VLT install $ADD $REG > $w/ref-add.log 2>&1; echo " the unpatched install: exit $?"; rm -rf node_modules)
cd $w/proj; serve 0
$R/${BINS%% *} scan --mode vendored --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json; ledger
$VLT install $REG > $w/inst.log 2>&1; echo " install after vendoring: exit $?"
$VLT install $ADD $REG > $w/add.log 2>&1; echo " vlt install $ADD: exit $?"; grep -m2 -i 'error' $w/add.log | cut -c1-200; rm -rf node_modules
echo " lock lines for it:"; grep -n "${PKG%@*}@\| ${PKG%@*}\"" vlt-lock.json | cut -c1-230 | sed 's/^/    /' | head -12
frozen added; run ${BINS%% *} c1 vendor --check
if [ -z "$NONEWER" ]; then serve 1
  $R/${BINS%% *} scan --mode vendored --yes --json $API > $w/s2.json 2>$w/s2.err; echo " newer patch scan exit $?"; summ $w/s2.json; ledger
  frozen newer; run ${BINS%% *} c2 vendor --check
fi
rm -rf $w/at-add; cp -r $w/proj $w/at-add
start() { cd /; rm -rf $w/p; cp -r $w/at-add $w/p; cd $w/p; }
for bin in $BINS; do
  echo "== $bin: vendor --revert"; start; run $bin rev-$bin vendor --revert --yes; frozen rev-$bin
  echo "== $bin: rollback"; start; run $bin rb-$bin rollback --yes; frozen rb-$bin
  echo "== $bin: remove"; start; run $bin rm-$bin remove pkg:npm/$PKG --yes; frozen rm-$bin
done
kill $HPID 2>/dev/null
