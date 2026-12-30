#!/bin/bash
# usage: devrow.sh <project> <port> <label> [extra dev args]; starts the project's dev server
# (DEV_CMD, default "npx vite"), prints what a browser renders, stops the server by pid.
proj=$1; port=$2; label=$3; shift 3
here=$(cd "$(dirname "$0")" && pwd)
cd "$proj" || exit 2
${DEV_CMD:-node node_modules/vite/bin/vite.js} --port $port --strictPort "$@" > /tmp/dev.$port.log 2>&1 &
pid=$!
up=no
for i in $(seq 1 80); do
  if curl -s --noproxy '*' -o /dev/null "http://localhost:$port/"; then up=yes; break; fi
  sleep 0.5
done
out=$(cd "$here" && node page.cjs "http://localhost:$port/")
echo "$label: browser renders [$out] (server up: $up)"
kill $pid 2>/dev/null; wait $pid 2>/dev/null
exit 0
