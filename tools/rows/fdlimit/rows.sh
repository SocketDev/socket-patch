#!/bin/bash
# rows.sh <cli> <work> [n] [limits...]: an agent scan of one project with n (default 1500) installed packages in
# each of six ecosystems (mk.py), under each soft RLIMIT_NOFILE, against countapi.py. Prints the exit status, the
# envelope's scannedPackages, and how many system calls failed with EMFILE (strace). Needs strace and python3.
SP=$(realpath "$1"); W=$(realpath -m "$2"); N=${3:-1500}; if [ $# -ge 3 ]; then shift 3; else shift $#; fi; LIMITS=${*:-1024 256 160 128 127 64 32 24 20 16 14 12 11 10}
HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18431}
rm -rf "$W"; mkdir -p "$W"; python3 "$HERE/mk.py" "$W/t" "$N" > /dev/null
python3 "$HERE/countapi.py" $PORT "$W/api.log" & API=$!; sleep 1
cd "$W/t/proj"
export HOME=$W/t/home CARGO_HOME=$W/t/home/.cargo SOCKET_PROXY_URL=http://127.0.0.1:$PORT NO_PROXY=127.0.0.1,localhost
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
for lim in $LIMITS; do : > "$W/api.log"
  (ulimit -n $lim; strace -f -qq -e trace=desc,file,network -e status=failed -o "$W/strace-$lim.log" "$SP" scan --mode agent --yes --json > "$W/out-$lim.json" 2> "$W/err-$lim.txt"; echo -n "limit $lim: exit $? ")
  python3 -c "
import json,sys
try:
    e=json.load(open(sys.argv[1])); print('status', e['status'], 'scanned', e.get('scannedPackages'), 'error', (e.get('error') or {}).get('code'), 'warnings', [w.get('code') for w in e.get('warnings') or []], end=' ')
except Exception: print('unparsed', open(sys.argv[1]).read()[:160], end=' ')" "$W/out-$lim.json"
  echo "EMFILE=$(grep -c EMFILE "$W/strace-$lim.log") batch requests=$(grep -c POST "$W/api.log")"
done
kill $API
