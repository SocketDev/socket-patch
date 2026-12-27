#!/bin/bash
# rows.sh <cli> <work dir> [port]: a patch update that rolls the recorded patch back first (the newer
# patch lists fewer files), with the manifest unwritable (`chattr +i`) and with a patched file
# unwritable. Follows the error's remedy (`socket-patch apply`). Needs npm and ../multiapi.py.
set -u; SP_BIN=$1; W=$2; PORT=${3:-18473}; HERE=$(cd "$(dirname "$0")" && pwd)
UA=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa; UB=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb; PURL=pkg:npm/left-pad@1.3.0
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
X="env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost $SP_BIN"
flt() { grep -v 'does not look like\|Got: tok\|Saved about\|^$'; }
st() { echo "  [state] index.js: $(tail -1 $1/node_modules/left-pad/index.js | cut -c1-30) | test.js: $(tail -1 $1/node_modules/left-pad/test.js | cut -c1-30) | manifest: $(python3 -c "import json;m=json.load(open('$1/.socket/manifest.json'))['patches'];print([v['uuid'][:8]+':'+str(len(v['files'])) for v in m.values()])") | blobs: $(ls $1/.socket/blobs | wc -l)"; }
stop() { kill "$(cat $W/api.pid)" 2>/dev/null; sleep 0.3; }
rm -rf $W; mkdir -p $W/pristine; (cd $W/pristine && npm init -y >/dev/null && npm install left-pad@1.3.0 >/dev/null 2>&1)
P=$W/pristine/node_modules/left-pad
cp $P/index.js $W/lp.before; (cat $W/lp.before; echo '// socket-patched A') > $W/lp.afterA; (cat $W/lp.before; echo '// socket-patched B') > $W/lp.afterB
cp $P/test.js $W/lt.before; (cat $W/lt.before; echo '// socket-patched A') > $W/lt.afterA
python3 $HERE/../multiapi.py $PORT $W/api.log $PURL $UA package/index.js=$W/lp.before=$W/lp.afterA package/test.js=$W/lt.before=$W/lt.afterA >/dev/null 2>&1 & echo $! > $W/api.pid; sleep 0.7
cp -a $W/pristine $W/base; echo "--- base: patch A (index.js, test.js)"; $X scan --mode agent --yes --cwd $W/base $API 2>&1 | flt | head -3; st $W/base; stop
python3 $HERE/../multiapi.py $PORT $W/api.log $PURL $UB package/index.js=$W/lp.before=$W/lp.afterB >/dev/null 2>&1 & echo $! > $W/api.pid; sleep 0.7
cp -a $W/base $W/ctl; echo "--- control: patch B (index.js only) on offer"; $X scan --mode agent --yes --cwd $W/ctl $API 2>&1 | flt | head -5; st $W/ctl
for row in "scan --mode agent --yes" "get $UB --mode agent --yes" "get $PURL --mode agent --yes"; do
  rm -rf $W/r; cp -a $W/base $W/r; chattr +i $W/r/.socket/manifest.json
  echo "--- manifest unwritable: $row"; $X $row --cwd $W/r $API 2>&1 | flt; echo "exit=${PIPESTATUS[0]}"; st $W/r
  echo "--- apply --offline, as the error says"; $X apply --offline --cwd $W/r 2>&1 | flt; echo "exit=${PIPESTATUS[0]}"; st $W/r
  $X apply --check --offline --cwd $W/r 2>&1 | flt | tail -1; chattr -i $W/r/.socket/manifest.json
done
rm -rf $W/r3; cp -a $W/base $W/r3; chattr +i $W/r3/node_modules/left-pad/test.js
echo "--- test.js unwritable: scan --mode agent --yes"; $X scan --mode agent --yes --cwd $W/r3 $API 2>&1 | flt; echo "exit=${PIPESTATUS[0]}"; st $W/r3
$X apply --check --offline --cwd $W/r3 2>&1 | flt | tail -1; chattr -i $W/r3/node_modules/left-pad/test.js
echo "--- cause fixed, the scan again"; $X scan --mode agent --yes --cwd $W/r3 $API 2>&1 | flt | head -5; st $W/r3; stop
