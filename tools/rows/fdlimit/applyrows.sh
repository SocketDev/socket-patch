#!/bin/bash
# applyrows.sh <cli> <work> [n] [limits...]: `apply --offline`, `apply --check`, `vex` and `rollback --offline`
# over 3n agent records (mk.py, mkmanifest.py) under each soft RLIMIT_NOFILE, a new project per limit. Prints
# each command's exit status and event counts, how many of the 3n files hold the patch afterwards, and how many
# system calls failed with EMFILE (strace). Needs strace and python3.
SP=$(realpath "$1"); W=$(realpath -m "$2"); N=${3:-400}; if [ $# -ge 3 ]; then shift 3; else shift $#; fi; LIMITS=${*:-1024 256 128 64 32 24 20 16 14 12}
HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$W"; mkdir -p "$W"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
summ() { python3 -c "
import json,sys,collections
try:
    e=json.load(open(sys.argv[1]))
    if 'statements' in e: print('statements', len(e['statements']), end=' '); sys.exit()
    c=collections.Counter((ev.get('action'), ev.get('errorCode') or '') for ev in e.get('events') or [])
    print('status', e.get('status'), 'error', (e.get('error') or {}).get('code'), dict((a+('/'+r if r else ''), k) for (a,r),k in c.items()), 'warnings', sorted(set(w.get('code') for w in e.get('warnings') or [])), end=' ')
except Exception as x: print('unparsed', open(sys.argv[1]).read()[:200].replace(chr(10),' '), end=' ')" "$1"; }
patched() { grep -rl '# patched' "$1/proj/node_modules" "$1/proj/.venv" "$1/proj/vendor/bundle" 2>/dev/null | wc -l; }
for lim in $LIMITS; do
  T=$W/t$lim; python3 "$HERE/mk.py" "$T" "$N" > /dev/null; python3 "$HERE/mkmanifest.py" "$T" "$N" > /dev/null
  cd "$T/proj"; export HOME=$T/home CARGO_HOME=$T/home/.cargo
  echo "== limit $lim, $((3*N)) records"
  for cmd in "apply --offline --json" "apply --check --offline --json" "vex --offline --product pkg:generic/app@1 -O -" "rollback --offline --yes --json"; do
    tag=$(echo $cmd | cut -d' ' -f1-2 | tr -d ' -')
    (ulimit -n $lim; strace -f -qq -e trace=desc,file -e status=failed -o "$W/strace-$lim-$tag.log" "$SP" $cmd > "$W/out-$lim-$tag.json" 2> "$W/err-$lim-$tag.txt"; echo -n "  $cmd: exit $? ")
    summ "$W/out-$lim-$tag.json"; echo "| EMFILE=$(grep -c EMFILE "$W/strace-$lim-$tag.log") | files holding the patch: $(patched "$T") | stderr: $(grep -m1 -i 'error\|too many' "$W/err-$lim-$tag.txt" | cut -c1-140)"
  done
done
