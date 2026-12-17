#!/bin/bash
# wdb.sh <tool> <api-port> <patch-port>: a newer patch with other digests on
# one hosted bench fixture. Needs W, BENCH and SP_BIN, as wd.sh does.
#   s1   first scan                                             -> w1, pinned to U
#   fb   the pristine project scanned against U' (other digests) -> wfb
#   nb   w1 scanned with U' on offer and U still granted         -> w-nb, should equal wfb
#   s2b  w1 scanned with every U not_found and U' on offer       -> w-s2b, should equal wfb
#   nb2  w-nb scanned again, same mode                           -> w-nb2, should equal w-nb
: "${W:?}" "${BENCH:?}" "${SP_BIN:?}"
here=$(cd "$(dirname "$0")" && pwd)
tool=$1; ap=$2; pp=$3
d=$W/$tool; mkdir -p "$d"; cd "$d" || exit 1
"$BENCH" serve "$tool/hosted" --bin "$SP_BIN" --scale 0.02 --work-dir "$d/fx" > serve.out 2>&1 &
echo $! > serve.pid
for i in $(seq 1 100); do grep -q '^env -i' serve.out && break; sleep 0.2; done
cmd=$(grep '^env -i' serve.out)
[ -n "$cmd" ] || { echo "$tool: no command"; cat serve.out; exit 1; }
api=$(echo "$cmd" | grep -o 'SOCKET_API_URL=[^ ]*' | cut -d= -f2)
patch=$(echo "$cmd" | grep -o 'SOCKET_PATCH_SERVER_URL=[^ ]*' | cut -d= -f2)
echo plain > mode
python3 "$here/flip.py" "$ap" "$pp" "$api" "$patch" "$d/mode" > flip.out 2>&1 &
echo $! > flip.pid
for i in $(seq 1 50); do grep -q ready flip.out && break; sleep 0.1; done
cmd=${cmd/SOCKET_API_URL=$api/SOCKET_API_URL=http://127.0.0.1:$ap}
cmd=${cmd/SOCKET_PATCH_SERVER_URL=$patch/SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$pp}
echo "$cmd" > cmd.sh
work=$(echo "$cmd" | grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' | cut -d= -f2)
snap() { [ -d "$d/$1" ] && find "$d/$1" -delete; cp -a "$work" "$d/$1"; }
reset() { find "$work" -mindepth 1 -delete; cp -a "$d/$1/." "$work/"; }
run() { echo "$2" > mode; bash cmd.sh > "$1.json" 2> "$1.err"; echo "$tool $1: exit $?"; }
snap w0
run s1 plain; snap w1
reset w0; run fb flipb; snap wfb
reset w1; run nb newerb; snap w-nb
run nb2 newerb; snap w-nb2
reset w1; run s2b flipb; snap w-s2b
kill "$(cat flip.pid)" "$(cat serve.pid)" 2>/dev/null
