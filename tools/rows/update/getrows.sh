#!/bin/bash
# getrows.sh <tool> <kind>: `get` as the updater, on a finished wdb.sh
# (kind b: flip.py, modes plain/newerb) or wdt.sh (kind t: two.py, modes
# plain/newerB) directory. Needs W, BENCH, SP_BIN (and BENCH_B for kind t).
#   g0  the pristine project, `get <purl>`, plain              -> should equal w1
#   gp  w1, `get <purl>` with U' on offer and U still granted   -> should equal wfb
#   gu  w1, `get --id <U'>`                                     -> should equal wfb
#   gd  w-nb (pinned to U'), `get --id <U>`                     -> should equal w1
: "${W:?}" "${BENCH:?}" "${SP_BIN:?}"
here=$(cd "$(dirname "$0")" && pwd)
tool=$1; kind=$2
d=$W/$tool; cd "$d" || exit 1
ap=$(grep -o 'SOCKET_API_URL=http://127.0.0.1:[0-9]*' cmd.sh | grep -o '[0-9]*$'); pp=$(grep -o 'SOCKET_PATCH_SERVER_URL=http://127.0.0.1:[0-9]*' cmd.sh | grep -o '[0-9]*$')
"$BENCH" serve "$tool/hosted" --bin "$SP_BIN" --scale 0.02 --work-dir "$d/fx" > serve.out 2>&1 &
echo $! > serve.pid
for i in $(seq 1 100); do grep -q '^env -i' serve.out && break; sleep 0.2; done
c=$(grep '^env -i' serve.out)
api=$(echo "$c" | grep -o 'SOCKET_API_URL=[^ ]*' | cut -d= -f2); patch=$(echo "$c" | grep -o 'SOCKET_PATCH_SERVER_URL=[^ ]*' | cut -d= -f2)
if [ "$kind" = t ]; then
  BENCH_PATCH_SALT=${BENCH_PATCH_SALT:- v2} "$BENCH_B" serve "$tool/hosted" --bin "$SP_BIN" --scale 0.02 --work-dir "$d/fxb" > serveb.out 2>&1 &
  echo $! > serveb.pid
  for i in $(seq 1 100); do grep -q '^env -i' serveb.out && break; sleep 0.2; done
  cb=$(grep '^env -i' serveb.out)
  apib=$(echo "$cb" | grep -o 'SOCKET_API_URL=[^ ]*' | cut -d= -f2); patchb=$(echo "$cb" | grep -o 'SOCKET_PATCH_SERVER_URL=[^ ]*' | cut -d= -f2)
  python3 "$here/two.py" "$ap" "$pp" "$api" "$patch" "$apib" "$patchb" "$d/mode" > flip.out 2>&1 &
  newer=newerB
else
  python3 "$here/flip.py" "$ap" "$pp" "$api" "$patch" "$d/mode" > flip.out 2>&1 &
  newer=newerb
fi
echo $! > flip.pid
for i in $(seq 1 50); do grep -q ready flip.out && break; sleep 0.1; done
work=$(grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' cmd.sh | cut -d= -f2)
purl=$(python3 -c "import json,sys,os; p=json.load(open('s1.json'))['events'][0]['purl']; print(p.lower() if os.environ.get('LOWER') else p)")
old=$(python3 -c "import json,sys; print(json.load(open('s1.json'))['events'][0]['uuid'])")
new=$(python3 -c "import json,sys; print(json.load(open('nb.json'))['events'][0]['uuid'])")
row() { # label from mode args...
  label=$1; from=$2; mode=$3; shift 3
  find "$work" -mindepth 1 -delete; cp -a "$d/$from/." "$work/"
  echo "$mode" > mode
  cmd=$(sed "s|scan --json|get $* --json|" cmd.sh)
  bash -c "$cmd" > "$label.json" 2> "$label.err"; echo "$tool $label: exit $? ($*)"
  [ -d "$d/w-$label" ] && find "$d/w-$label" -delete; cp -a "$work" "$d/w-$label"
}
row g0 w0 plain "$purl"
row gp w1 $newer "$purl"
row gu w1 $newer --id "$new"
row gd w-nb $newer --id "$old"
kill "$(cat flip.pid)" "$(cat serve.pid)" 2>/dev/null; [ "$kind" = t ] && kill "$(cat serveb.pid)" 2>/dev/null
