#!/bin/bash
# wd.sh <tool> <api-port> <patch-port>: the patch-update rows of one bench
# fixture (`socket-patch-bench list` names the tools). Needs W (a work
# root), BENCH (the bench binary) and SP_BIN (the CLI). Snapshots of the
# fixture's work directory are kept beside the rows' envelopes.
#   s1  first scan                                      -> w1, pinned to U
#   s2  w1 scanned with every U not_found, U' on offer  -> w2, should equal wf
#   f   the pristine project scanned against U'         -> wf
#   g   w1 scanned with every U withdrawn, none on offer -> wg, should equal w0
#   n   w1 scanned with U' on offer and U still granted -> w-n, should equal wf
# No registry is reachable, so a restore that needs one fails in s2 and g
# (Maven, Gradle and Hatch restore without one). For a registry, add its
# SOCKET_*_URL to cmd.sh and use row.sh.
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
run s2 flip;  snap w2
reset w0; run f flip; snap wf
reset w1; run g gone; snap wg
reset w1; run n newer; snap w-n
kill "$(cat flip.pid)" "$(cat serve.pid)" 2>/dev/null
