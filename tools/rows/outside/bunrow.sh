#!/bin/bash
# usage: bunrow.sh <port> <shape>   shape: member-tgz | member-url | alias-tgz | member-dir | control
# env: LOCKB=1 (bun.lockb through bunfig.toml), BIN (a binary in ROWS_HOME, default sp-main), ROWS_HOME,
# hapi.py (tools/rows) serving ms@2.1.3 on <port>.
# A Bun project that takes ms@2.1.3 from the registry and a second copy of the same release from outside it.
# Hosted scan (JSON), a frozen install, then list, vex, rollback, remove, a rescan, scan --vex, vendor and a
# vendored scan, each on a copy of the scanned project (before/ and scanned/ keep the two states).
R=${ROWS_HOME:?}; PORT=$1; SHAPE=$2; w=$R/outside/bunrow-$SHAPE${LOCKB:+-lockb}${BIN:+-$BIN}; rm -rf $w; mkdir -p $w/proj/packages/a; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$w/xdg CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
root='{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}'
case $SHAPE in
  member-tgz) npm pack ms@2.1.3 --silent --pack-destination . >/dev/null; spec='{"ms":"file:../../ms-2.1.3.tgz"}';;
  member-url) spec='{"ms":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}';;
  member-dir) npm pack ms@2.1.3 --silent --pack-destination . >/dev/null; mkdir msdir; tar xzf ms-2.1.3.tgz -C msdir --strip-components=1; rm ms-2.1.3.tgz
              python3 -c "import json;p='msdir/package.json';d=json.load(open(p));d.pop('devDependencies',None);json.dump(d,open(p,'w'),indent=2)"; spec='{"ms":"file:../../msdir"}';;
  alias-tgz)  npm pack ms@2.1.3 --silent --pack-destination . >/dev/null; root='{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3","ms-copy":"file:./ms-2.1.3.tgz"}}'; spec='{}';;
  control)    spec='{"ms":"2.1.3"}';;
esac
echo "$root" > package.json; echo "{\"name\":\"a\",\"version\":\"1.0.0\",\"dependencies\":$spec}" > packages/a/package.json
[ -n "$LOCKB" ] && printf '[install]\nsaveTextLockfile = false\n' > bunfig.toml
bun install > $w/install.log 2>&1; echo "== bun $(bun --version) $SHAPE${LOCKB:+ (bun.lockb)}: install exit $?; lock: $(ls bun.lock bun.lockb 2>/dev/null | tr '\n' ' ')"
[ -f bun.lock ] && grep -n '"ms\|ms-copy\|a/ms' bun.lock | grep -v '^\s*[0-9]*:\s*"ms": "2\|dependencies' | cut -c1-200 | sed 's/^/     /'
rm -rf node_modules packages/a/node_modules; cp -a $w/proj $w/before
sp() { $R/${BIN:-sp-main} "$@" $API 2>&1 | grep -v 'api-token does not look\|Got: tok'; return ${PIPESTATUS[0]}; }
js() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('     not json:', open('$1').read()[:200].replace(chr(10),' ')); sys.exit()
er=e.get('error') or {}
print('     status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, ('error '+str(er.get('code'))) if er else '')
for ev in e.get('events',[]):
    if ev.get('action') in ('skipped','failed'): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'))
def walk(o,seen=set()):
    if isinstance(o,dict):
        if 'detail' in o and 'code' in o and o['code'] not in seen: seen.add(o['code']); print('      warning', o['code'])
        for v in o.values(): walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
walk(e)"; }
$R/${BIN:-sp-main} scan --mode hosted --yes --json $API > $w/scan.json 2>/dev/null; echo "-- scan --mode hosted --yes: exit $?"; js $w/scan.json
echo "     lock changed: $(for f in bun.lock bun.lockb; do [ -f $f ] && { cmp -s $f $w/before/$f && echo no || echo yes; }; done)"
cp -a $w/proj $w/scanned
bun install --frozen-lockfile > $w/frozen.log 2>&1; echo "-- bun install --frozen-lockfile: exit $?"
for f in $(find node_modules -path '*node_modules/ms*/index.js' 2>/dev/null | sort); do echo "     $(echo $f | sed 's#node_modules/.bun/##' | cut -c1-70): $(head -c 22 $f | head -1)"; done
for cmd in "list" "vex -O $w/vex.json" "rollback --yes" "remove pkg:npm/ms@2.1.3 --yes" "scan --mode hosted --yes" "scan --mode hosted --yes --vex $w/inrun.json" "vendor --yes" "scan --mode vendored --yes"; do
  n=$(echo $cmd | cut -d' ' -f1); cd /; rm -rf $w/c; cp -a $w/proj $w/c; cd $w/c
  $R/${BIN:-sp-main} $cmd --json $API > $w/$n.json 2>/dev/null; code=$?
  echo "-- $(echo $cmd | sed "s#$w/##"): exit $code   lock $(for f in bun.lock bun.lockb; do [ -f $f ] && { cmp -s $f $w/before/$f && echo 'as before the scan' || { cmp -s $f $w/scanned/$f && echo 'as the scan left it' || echo 'changed'; }; }; done)"; js $w/$n.json
done
