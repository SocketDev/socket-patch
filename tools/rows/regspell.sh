#!/bin/bash
# regspell.sh <work> <cli> <port>: spellings of SOCKET_NPM_REGISTRY under a hosted npm undo. One npm project
# (left-pad 1.3.0, locked by the real npm), pinned by `scan --mode hosted` against hapi.py, then
# `rollback --yes --json` with the variable unset, as the default, with a trailing slash, a trailing line break,
# both, a trailing space, and holding only a space or only a line break. Prints the exit code, the events and
# whether the lock is the one from before the scan. Needs npm and the public registry.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1 HOME=$W/home NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
rm -rf $W/orig $W/pinned $W/home; mkdir -p $W/orig $W/home; cd $W/orig
echo '{"name":"regrow","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > package.json
npm install --silent --no-audit --no-fund --package-lock-only >/dev/null 2>&1
python3 $HERE/hapi.py $PORT $W/hapi.log left-pad@1.3.0 > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 120); do [ -s $W/hapi.out ] && break; sleep 0.5; done
cp -r $W/orig $W/pinned; (cd $W/pinned && $BIN scan --mode hosted --yes --json $API > $W/scan.json 2> $W/scan.err; echo "scan: exit $?")
NL='
'
row() { rm -rf $W/row; cp -r $W/pinned $W/row; cd $W/row
  if [ "$2" = UNSET ]; then $BIN rollback --yes --json $API > $W/r.json 2> $W/r.err; else SOCKET_NPM_REGISTRY="$2" $BIN rollback --yes --json $API > $W/r.json 2> $W/r.err; fi
  echo "== $1: exit $?"; python3 -c "
import json; e=json.load(open('$W/r.json')); print('  ', e['status'], {k:v for k,v in e['summary'].items() if v}, e.get('error') or '')
for ev in e['events']: print('   ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))"
  cmp -s $W/orig/package-lock.json package-lock.json && echo "   the lock: as before the scan" || echo "   the lock: still pinned"; }
row "unset" UNSET; row "the default" "https://registry.npmjs.org"; row "a trailing slash" "https://registry.npmjs.org/"
row "a trailing line break" "https://registry.npmjs.org$NL"; row "a slash and a line break" "https://registry.npmjs.org/$NL"
row "a trailing space" "https://registry.npmjs.org "; row "only a space" " "; row "only a line break" "$NL"
kill $HPID 2>/dev/null
