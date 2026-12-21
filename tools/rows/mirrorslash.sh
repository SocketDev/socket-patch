#!/bin/bash
# mirrorslash.sh <work> <cli> <api port> <mirror port>: a hosted npm undo with SOCKET_NPM_REGISTRY naming a
# strict mirror (strictmirror.py: 404 for a path that starts `//`). One npm project (left-pad 1.3.0, locked by
# the real npm), pinned by `scan --mode hosted` against hapi.py, then `rollback --yes --json` with the mirror
# given plainly, with a trailing slash, with a trailing line break, and with a slash and a line break. Prints
# the exit code, the events, whether the lock is the one from before the scan, and what the mirror was asked.
# Needs npm and the public registry.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MPORT=$4; HERE=$(cd "$(dirname "$0")" && pwd); ROWS=${ROWS:-$HERE}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1 HOME=$W/home NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
rm -rf $W/orig $W/pinned $W/home $W/mirror.log; mkdir -p $W/orig $W/home; cd $W/orig
echo '{"name":"regrow","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > package.json
npm install --silent --no-audit --no-fund --package-lock-only >/dev/null 2>&1
python3 $ROWS/hapi.py $PORT $W/hapi.log left-pad@1.3.0 > $W/hapi.out 2>&1 & HPID=$!
python3 $HERE/strictmirror.py $MPORT $W/mirror.log > $W/mirror.out 2>&1 & MPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && [ -s $W/mirror.out ] && break; sleep 0.5; done
cp -r $W/orig $W/pinned; (cd $W/pinned && $BIN scan --mode hosted --yes --json $API > $W/scan.json 2> $W/scan.err; echo "scan: exit $?")
NL='
'
row() { rm -rf $W/row; cp -r $W/pinned $W/row; cd $W/row; : > $W/mirror.log
  SOCKET_NPM_REGISTRY="$2" $BIN rollback --yes --json $API > $W/r.json 2> $W/r.err
  echo "== $1: exit $?"; python3 -c "
import json; e=json.load(open('$W/r.json')); print('  ', e['status'], {k:v for k,v in e['summary'].items() if v}, e.get('error') or '')
for ev in e['events']: print('   ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))"
  cmp -s $W/orig/package-lock.json package-lock.json && echo "   the lock: as before the scan" || echo "   the lock: still pinned"
  sed 's/^/   mirror: /' $W/mirror.log; }
M=http://127.0.0.1:$MPORT
row "the mirror" "$M"; row "a trailing slash" "$M/"; row "a trailing line break" "$M$NL"; row "a slash and a line break" "$M/$NL"
kill $HPID $MPID 2>/dev/null
