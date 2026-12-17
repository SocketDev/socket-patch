#!/bin/bash
# vexwd.sh <tool> <api-port> <patch-port>: the patch-update rows of one
# hosted bench fixture (../update/wd.sh), each with an embedded `--vex`
# over the document the row before left, and a standalone `vex` of the
# tree the row leaves as its oracle. Needs W (a work root), BENCH (the
# bench binary), SP_BIN (the CLI) and FLIP (../update/flip.py).
#   s1  first scan --vex                                  -> w1 + the day-1 document
#   r   w1 scanned again                                  -> same statements
#   s2  w1 scanned with every U not_found, U' on offer
#   g   w1 scanned with every U withdrawn, none on offer
#   n   w1 scanned with U' on offer and U still granted
#   a   `apply --vex` over w1 (a hosted project has no manifest)
#   ag  `apply --vex` over w1 with every U withdrawn
# Each row writes <row>.json/.err, <row>.doc (the document it left, if
# any), <row>.oracle.json/.oracle.err and <row>.code / <row>.ocode.
: "${W:?}" "${BENCH:?}" "${SP_BIN:?}" "${FLIP:?}"
tool=$1; ap=$2; pp=$3
d=$W/$tool; mkdir -p "$d"; cd "$d" || exit 1
"$BENCH" serve "$tool/hosted" --bin "$SP_BIN" --scale 0.02 --work-dir "$d/fx" > serve.out 2>&1 &
echo $! > serve.pid
for i in $(seq 1 150); do grep -q '^env -i' serve.out && break; sleep 0.2; done
cmd=$(grep '^env -i' serve.out)
[ -n "$cmd" ] || { echo "$tool: no command"; cat serve.out; exit 1; }
api=$(echo "$cmd" | grep -o 'SOCKET_API_URL=[^ ]*' | cut -d= -f2)
patch=$(echo "$cmd" | grep -o 'SOCKET_PATCH_SERVER_URL=[^ ]*' | cut -d= -f2)
echo plain > mode
python3 "$FLIP" "$ap" "$pp" "$api" "$patch" "$d/mode" > flip.out 2>&1 &
echo $! > flip.pid
for i in $(seq 1 50); do grep -q ready flip.out && break; sleep 0.1; done
cmd=${cmd/SOCKET_API_URL=$api/SOCKET_API_URL=http://127.0.0.1:$ap}
cmd=${cmd/SOCKET_PATCH_SERVER_URL=$patch/SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$pp}
echo "$cmd" > cmd.sh
work=$(echo "$cmd" | grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' | cut -d= -f2)
doc=$work/socket.vex.json
product=pkg:generic/bench-app@1.0.0
snap() { [ -d "$d/$1" ] && find "$d/$1" -delete; cp -a "$work" "$d/$1"; }
reset() { find "$work" -mindepth 1 -delete; cp -a "$d/$1/." "$work/"; }
# run <label> <mode> <host command, e.g. "scan --json">
run() {
  echo "$2" > mode
  local c=${cmd/scan --json/$3 --vex $doc --vex-product $product}
  bash -c "$c" > "$1.json" 2> "$1.err"; echo $? > "$1.code"
  rm -f "$1.doc"; [ -f "$doc" ] && cp "$doc" "$1.doc"
  local o=${cmd/scan --json/vex --output $d/$1.oracle.json --product $product}
  rm -f "$1.oracle.json"
  bash -c "$o" > "$1.oracle.err" 2>&1; echo $? > "$1.ocode"
  echo "$tool $1: exit $(cat "$1.code"), oracle exit $(cat "$1.ocode")"
}
snap w0
run s1 plain "scan --json"; snap w1
run r plain "scan --json"
reset w1; run s2 flip "scan --json"; snap w2
reset w1; run g gone "scan --json"; snap wg
reset w1; run n newer "scan --json"; snap w-n
reset w1; run a plain "apply --json"; snap w-a
reset w1; run ag gone "apply --json"; snap w-ag
kill "$(cat flip.pid)" "$(cat serve.pid)" 2>/dev/null
