#!/bin/bash
# usage: row.sh <work-dir> <repository> <cli> [port]
# The PyPI launcher (pypi/socket-patch/socket_patch/__init__.py) in front of
# the binary, under SIGTERM, SIGINT and SIGHUP sent to the launcher's pid
# while a scan waits on an API that accepts and never answers. Prints what
# the pid runs, its children, the exit status and the binaries left.
# No `setsid`: it forks when the caller leads a process group, and `$!` is
# then a parent that has already exited.
W=$1; REPO=$2; SP=$3; PORT=${4:-8491}
rm -rf $W; mkdir -p $W/socket_patch/bin $W/proj/node_modules/left-pad
cp $REPO/pypi/socket-patch/socket_patch/__init__.py $W/socket_patch/
cp $SP $W/socket_patch/bin/socket-patch
cat > $W/stall.py <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
conns = []
while True:
    c, _ = s.accept(); conns.append(c)
PY
python3 $W/stall.py $PORT & stall=$!; sleep 0.5
cd $W/proj
printf '{"name":"p","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n' > package.json
printf '{"name":"left-pad","version":"1.3.0"}\n' > node_modules/left-pad/package.json
echo 'module.exports=1' > node_modules/left-pad/index.js
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost
ARGS="scan --mode agent --yes --api-url http://127.0.0.1:$PORT --api-token tok --org o"
for sig in TERM INT HUP; do
  PYTHONPATH=$W python3 -c 'import socket_patch; socket_patch.main()' $ARGS >/dev/null 2>$W/err.$sig & pid=$!
  sleep 2
  echo "sig=$sig pid=$pid runs $(readlink /proc/$pid/exe | sed "s#$W#<work>#") children=[$(pgrep -P $pid | tr '\n' ' ')]"
  kill -$sig $pid; wait $pid; echo "  exit=$?  binaries left: $(pgrep -f 'socket_patch/bin/socket-patch' | wc -l)"
done
$SP $ARGS >/dev/null 2>&1 & pid=$!; sleep 2; kill -TERM $pid; wait $pid; echo "the bare binary, TERM: exit=$?"
kill $stall
