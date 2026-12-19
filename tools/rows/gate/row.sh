#!/bin/bash
# usage: row.sh <label> <port> <vendored|hosted> <pkg>[=<file>]...   env: LOADS (names to require; default ms supports-color)
# One Bun (bun*), Yarn 1 (yarn1*) or npm (npm*) project under $ROWS_HOME/proj/<label>/{proj,orig} against ../hapi.py:
# the scan, a frozen install in a fresh copy with a cold cache, a plain install there, what a member loads, vex,
# a second scan, the undo byte for byte. For a project that carries an install gate (bunfig.toml, .npmrc, .yarnrc).
R=${ROWS_HOME:?a work dir holding sp-main}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PORT=$2; MODE=$3; shift 3; PKGS="$@"
d=$R/proj/$label; w=$d/gate-$PORT-$MODE; rm -rf $w; mkdir -p $w/proj; (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/proj && tar xf -); cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
SP=${SP:-$R/sp-main}; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
python3 $HERE/../hapi.py $PORT $w/hapi.log $PKGS > $w/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $w/hapi.out)" -ge $(echo $PKGS | wc -w) ] && break; sleep 0.5; done; sleep 1
case $label in bun*) lock=bun.lock;; yarn1*) lock=yarn.lock;; npm*) lock=package-lock.json;; esac
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:400]); sys.exit()
print('  status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:400])
for wn in e.get('warnings',[]) or []: print('   warning', str(wn)[:400])
"; }
frozen() { case $label in
  npm*) npm ci --no-audit --no-fund --cache $1-cache ;;
  yarn1*) yarn install --frozen-lockfile --cache-folder $1-cache ;;
  bun*) BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  esac; }
plain() { case $label in
  npm*) npm install --no-audit --no-fund --cache $1-cache ;;
  yarn1*) yarn install --cache-folder $1-cache ;;
  bun*) BUN_INSTALL_CACHE_DIR=$1-cache bun install ;;
  esac; }
loads() { for p in ${LOADS:-ms supports-color}; do node -e "const f=require.resolve('$p');console.log('$p', require('fs').readFileSync(f,'utf8').startsWith('/* socket-patched') ? 'patched' : 'UPSTREAM')" 2>&1 | tail -1; done | tr '\n' ';'; }
echo "== $label $MODE ($PKGS)"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan exit $?"; summ $w/s1.json
f=$w/fresh; mkdir -p $f; tar cf - --exclude=node_modules . | (cd $f && tar xf -)
(cd $f; frozen $w/fresh > $w/frozen.log 2>&1; echo "  frozen install, cold cache: exit $?"; grep -m3 -i 'error\|minimum\|age' $w/frozen.log | cut -c1-220; echo "   loads: $(loads)"
 cp $lock $w/l0; plain $w/fresh > $w/plain.log 2>&1; echo "  plain install: exit $?; lock changed: $(cmp -s $lock $w/l0 && echo no || echo YES)"; grep -m3 -i 'error\|minimum\|age' $w/plain.log | cut -c1-220; echo "   loads: $(loads)"
 if [ $MODE = vendored ]; then $SP vendor --check --json $API > $w/check.json 2>&1; echo "  vendor --check exit $?"; $SP vex --offline > $w/vex.json 2> $w/vex.err; else $SP vex $API > $w/vex.json 2> $w/vex.err; fi
 echo "  vex exit $? $(python3 -c "import json;d=json.load(open('$w/vex.json'));print([(s.get('status'),len(s.get('products',[{}])[0].get('subcomponents',[]))) for s in d.get('statements',[])])" 2>&1 | cut -c1-200)")
cp $lock $w/l1; cp package.json $w/p1
$SP scan --mode $MODE --yes --json $API > $w/s2.json 2>$w/s2.err; echo " second scan exit $? changed: lock $(cmp -s $lock $w/l1 && echo no || echo YES) package.json $(cmp -s package.json $w/p1 && echo no || echo YES)"; summ $w/s2.json
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $w/u1.json 2>$w/u1.err; else $SP rollback --yes --json $API > $w/u1.json 2>$w/u1.err; fi; echo " undo exit $?"; summ $w/u1.json
echo "  after the undo: $(for g in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$g $g && echo -n "$g same; " || echo -n "$g DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | wc -l) files"
kill $HPID 2>/dev/null
