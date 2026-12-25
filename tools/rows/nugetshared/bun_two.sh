#!/bin/bash
# usage: bun_two.sh <work-dir> <cli> <hapi.py> [port]
# Two Bun projects on one install cache that lock ms@2.1.3: B is never
# scanned, A gets a hosted scan. Prints the first line of ms/index.js in
# each after every install, and the cache's entries.
W=$1; SP=$2; HAPI=$3; PORT=${4:-8477}
rm -rf $W; mkdir -p $W/cache $W/a $W/b
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1 NO_PROXY=127.0.0.1,localhost BUN_INSTALL_CACHE_DIR=$W/cache
python3 $HAPI $PORT $W/hapi.log ms@2.1.3 > $W/hapi.out 2>&1 & hapi=$!
for i in $(seq 1 20); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done
mark() { printf '    %-46s ms/index.js: %s\n' "$1" "$(head -1 $2/node_modules/ms/index.js 2>/dev/null | cut -c1-40)"; }
PJ='{"name":"app","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}'
for p in b a; do (cd $W/$p && echo "$PJ" > package.json && git init -q && bun install > $W/$p-0.log 2>&1; echo "$p: bun install: exit $?"; mark $p $W/$p); done
cp $W/b/bun.lock $W/b.lock.orig
cd $W/a
$SP scan --mode hosted --yes --json --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT > $W/a-scan.json 2> $W/a-scan.err; echo "a: scan --mode hosted: exit $?"
grep -n '"ms"' bun.lock | cut -c1-160
bun install > $W/a-1.log 2>&1; echo "a: bun install over the tree: exit $?"; mark a $W/a
bun install --frozen-lockfile > $W/a-2.log 2>&1; echo "a: frozen over the tree: exit $?"; mark a $W/a
rm -rf node_modules; bun install --frozen-lockfile > $W/a-3.log 2>&1; echo "a: no node_modules, frozen: exit $?"; mark a $W/a
echo "the cache:"; ls $W/cache | sed 's/^/    /'
cd $W/b
bun install --frozen-lockfile > $W/b-1.log 2>&1; echo "b: frozen over the tree: exit $?"; mark b $W/b
rm -rf node_modules; bun install --frozen-lockfile > $W/b-2.log 2>&1; echo "b: no node_modules, frozen: exit $?"; mark b $W/b
cmp -s bun.lock $W/b.lock.orig && echo "b: bun.lock byte for byte"
cd $W/a; rm -rf node_modules; bun install --frozen-lockfile > $W/a-4.log 2>&1; echo "a again: no node_modules, frozen: exit $?"; mark a $W/a
kill $hapi
