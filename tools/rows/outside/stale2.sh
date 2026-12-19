#!/bin/bash
# usage: stale2.sh <port> <with-copy> <stale>   with-copy: pnpm|yarn1|bun|npm   stale: npm|pnpm|yarn1   env: BIN, ROWS_HOME
# Two npm-family locks of one project. <stale> is written while the project declares ms@2.1.3 alone; then the
# project gains a tarball copy of the release under another name and only <with-copy>'s lock is refreshed.
# Hosted scan, list, rollback, list again; which locks still name the patch server after each step.
R=${ROWS_HOME:?}; PORT=$1; A=$2; B=$3; BIN=${BIN:-sp-main}; w=$R/outside/stale2-$A-$B-$BIN; rm -rf $w; mkdir -p $w/proj; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$w/xdg CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
lock() { case $1 in
  npm)   npm install --package-lock-only --no-audit --no-fund > $w/$1.log 2>&1;;
  pnpm)  pnpm install --lockfile-only > $w/$1.log 2>&1;;
  yarn1) yarn install --non-interactive > $w/$1.log 2>&1; rm -rf node_modules;;
  bun)   bun install > $w/$1.log 2>&1; rm -rf node_modules;;
esac; echo "   $1 lock: exit $?"; }
echo "== $BIN: $A holds the copy, $B was locked before it"
echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}' > package.json; lock $B
npm pack ms@2.1.3 --silent --pack-destination . >/dev/null
echo '{"name":"root","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3","ms-copy":"file:./ms-2.1.3.tgz"}}' > package.json; lock $A
cp -a $w/proj $w/before
LOCKS="bun.lock package-lock.json pnpm-lock.yaml yarn.lock"
pins() { for f in $LOCKS; do [ -f $f ] && echo -n "$f: $(grep -c "127.0.0.1:$PORT/patch" $f) pin line(s)$(cmp -s $f $w/before/$f && echo ' (as before the scan)'); "; done; echo; }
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
        if 'detail' in o and 'code' in o and o['code'] not in seen and o['code'] not in ('redirect_npm_allow_remote','reinstall_required','redirect_pnpm_trust_lockfile','pnpm_trust_lockfile_left','redirect_yarn_classic_berry_migration'): seen.add(o['code']); print('       warning', o['code'])
        for v in o.values(): walk(v)
    elif isinstance(o,list):
        for v in o: walk(v)
walk(e)"; }
run() { n=$1; shift; $R/$BIN "$@" --json $API > $w/$n.json 2>/dev/null; echo "-- $*: exit $?"; js $w/$n.json; echo "     $(pins)"; }
run scan scan --mode hosted --yes
run list1 list
run rollback rollback --yes
run list2 list
