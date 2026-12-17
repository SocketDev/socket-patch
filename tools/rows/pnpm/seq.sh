#!/bin/bash
# usage: seq.sh <label> <pnpm-bin> <port> <pkg>...   vendored: scan, a newer patch of the same releases, the undo
S=${ROWS_HOME:?a work dir holding sp-main (and sp-old for dif.sh); projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; PORT=$3; shift 3; PKGS="$@"
d=$S/tar/$label; w=$d/seq-$PORT${TAG}; rm -rf $w; mkdir -p $w/proj; (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/proj && tar xf -); cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP=${SP:-$S/sp-main}; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; local pk="$PKGS"; [ "$1" = 1 ] && [ -n "$PKGS2" ] && pk="$PKGS2"; HAPI_SEED=$1 python3 $HERE/../hapi.py $PORT $w/hapi.log $pk > $w/hapi$1.out 2>&1 & HPID=$!; for i in $(seq 60); do [ "$(wc -l < $w/hapi$1.out)" -ge $(echo $pk | wc -w) ] && break; sleep 0.5; done; sleep 1; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or '')[:330])
"; }
fresh() { local f=$w/$1; rm -rf $f $w/$1-store; mkdir -p $f; (cd $w/proj && tar cf - --exclude=node_modules .) | (cd $f && tar xf -)
  (cd $f && $PN install --frozen-lockfile --store-dir $w/$1-store --config.virtualStoreType=project > $w/$1.log 2>&1; echo "  frozen install [$1]: exit $?"; grep -m2 'ERR_PNPM' $w/$1.log | cut -c1-300
   for f2 in $(find node_modules -path "*node_modules/*/index.js" -newer $w/hapi0.out 2>/dev/null | xargs grep -l 'socket-patched' 2>/dev/null | head -8); do echo "    $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done) }
left() { echo "  files: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | tr '\n' ' ')"; }
serve 0
echo "== $label ($PKGS)"; $SP scan --mode vendored --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
serve 1
$SP scan --mode vendored --yes --json $API > $w/s2.json 2>$w/s2.err; echo " newer patch scan exit $?"; summ $w/s2.json
grep -c 'a00000' pnpm-lock.yaml pnpm-workspace.yaml package.json 2>/dev/null | tr '\n' ' '; echo "(old uuid refs)"
fresh f2
cp -r $w/proj $w/proj-at-newer
$SP vendor --check --json $API > $w/c2.json 2>&1; echo " vendor --check exit $?"
$SP vendor --revert --yes --json $API > $w/u1.json 2>$w/u1.err; echo " vendor --revert exit $?"; summ $w/u1.json; left
if [ -d .socket/vendor ]; then
  $SP vendor --revert --yes --json $API > $w/u2.json 2>$w/u2.err; echo " vendor --revert again exit $?"; summ $w/u2.json; left
  $SP vendor --check --json $API > $w/c3.json 2>&1; echo " vendor --check exit $?"; summ $w/c3.json
  $SP vex $API > $w/vex.json 2> $w/vex.err; echo " vex exit $?: $(grep -v 'api-token\|Got: tok' $w/vex.err | head -3 | cut -c1-300)"
  $SP scan --mode vendored --prune --dry-run --yes --json $API > $w/p.json 2>&1; echo " scan --prune --dry-run exit $?"; summ $w/p.json
  for alt in rollback remove; do rm -rf $w/alt; cp -r $w/proj-at-newer $w/alt; (cd $w/alt; if [ $alt = remove ]; then $SP remove pkg:npm/has-flag@4.0.0 --yes --json $API > $w/$alt.json 2>&1; else $SP rollback --yes --json $API > $w/$alt.json 2>&1; fi; echo " [$alt from the newer state] exit $?"; summ $w/$alt.json; left); done
fi
kill $HPID 2>/dev/null
