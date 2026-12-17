#!/bin/bash
# up.sh <tool dir>: restart the bench server and the proxy for a finished wd.sh directory (same ports as cmd.sh).
d=$1; cd "$d" || exit 1
tool=$(basename "$d")
ap=$(grep -o 'SOCKET_API_URL=http://127.0.0.1:[0-9]*' cmd.sh | grep -o '[0-9]*$'); pp=$(grep -o 'SOCKET_PATCH_SERVER_URL=http://127.0.0.1:[0-9]*' cmd.sh | grep -o '[0-9]*$')
"$BENCH" serve "$tool/hosted" --bin "$SP_BIN" --scale 0.02 --work-dir "$d/fx" > serve.out 2>&1 &
echo $! > serve.pid
for i in $(seq 1 100); do grep -q '^env -i' serve.out && break; sleep 0.2; done
cmd=$(grep '^env -i' serve.out)
api=$(echo "$cmd" | grep -o 'SOCKET_API_URL=[^ ]*' | cut -d= -f2); patch=$(echo "$cmd" | grep -o 'SOCKET_PATCH_SERVER_URL=[^ ]*' | cut -d= -f2)
python3 "$(dirname "$0")/flip.py" "$ap" "$pp" "$api" "$patch" "$d/mode" > flip.out 2>&1 &
echo $! > flip.pid
for i in $(seq 1 50); do grep -q ready flip.out && break; sleep 0.1; done
