#!/bin/bash
# usage: twolock.sh <port> <also> <shape>   also: npm|pnpm   shape: alias-tgz|member-tgz   env: BIN, ROWS_HOME
# A Bun project with a tarball copy of ms@2.1.3 (as bunrow.sh) that ALSO carries a second npm-family lock.
# STALE=1 (alias-tgz): the second lock is written before the copy is declared, so only bun.lock holds the copy.
# Hosted scan, list, rollback, list again; which locks still name the patch server after each step.
R=${ROWS_HOME:?}; PORT=$1; ALSO=$2; SHAPE=$3; BIN=${BIN:-sp-main}; w=$R/outside/two-$ALSO-$SHAPE-$BIN${STALE:+-stale}; rm -rf $w; mkdir -p $w/proj/packages/a; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$w/xdg CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
npm pack ms@2.1.3 --silent --pack-destination . >/dev/null
case $SHAPE in
  alias-tgz)  echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3","ms-copy":"file:./ms-2.1.3.tgz"}}' > package.json; rmdir packages/a packages;;
  member-tgz) echo '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}' > package.json
              echo '{"name":"a","version":"1.0.0","dependencies":{"ms":"file:../../ms-2.1.3.tgz"}}' > packages/a/package.json;;
esac
if [ -n "$STALE" ]; then cp package.json $w/pkg.full; echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}' > package.json; fi
bun install > $w/bun.log 2>&1; echo "== $BIN, bun + $ALSO, $SHAPE${STALE:+, the second lock made before the copy was added}: bun install exit $?"
case $ALSO in
  npm)  npm install --package-lock-only --no-audit --no-fund > $w/npm.log 2>&1; echo "   npm lock exit $?";;
  pnpm) [ -d packages ] && printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml; pnpm install --lockfile-only > $w/pnpm.log 2>&1; echo "   pnpm lock exit $?";;
esac
if [ -n "$STALE" ]; then cp $w/pkg.full package.json; bun install > $w/bun2.log 2>&1; echo "   bun install with the copy: exit $?"; fi
rm -rf node_modules packages/a/node_modules; cp -a $w/proj $w/before
pins() { for f in bun.lock package-lock.json pnpm-lock.yaml; do [ -f $f ] && echo -n "$f: $(grep -c "127.0.0.1:$PORT/patch" $f) pin line(s)$(cmp -s $f $w/before/$f && echo ' (as before the scan)'); "; done; echo; }
js() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('     not json'); sys.exit()
er=e.get('error') or {}
print('     status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, ('error '+str(er.get('code'))) if er else '')
for ev in e.get('events',[]):
    d=ev.get('details') or {}
    print('      ', ev.get('action'), ev.get('purl'), ev.get('errorCode') or '', d.get('lockfiles') or '')
seen=set()
def walk(o):
    if isinstance(o,dict):
        if 'detail' in o and 'code' in o and o['code'] not in seen: seen.add(o['code']); print('       warning', o['code'])
        for v in o.values(): walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
walk(e)"; }
run() { n=$1; shift; $R/$BIN "$@" --json $API > $w/$n.json 2>/dev/null; echo "-- $*: exit $?"; js $w/$n.json; echo "     $(pins)"; }
run scan scan --mode hosted --yes
run list1 list
run rollback rollback --yes
run list2 list
