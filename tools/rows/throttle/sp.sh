#!/bin/bash
# sp.sh <project dir> <socket-patch args...>: run the CLI (SP_BIN) against
# the throttling proxy (PROXY_PORT, default 8792) in front of the stand-in
# (UP_PORT, default 8791). With OUT=<prefix> the streams go to
# <prefix>.stdout and <prefix>.stderr; without it they pass through. Prints
# "exit <n> <seconds>".
dir="$1"; shift
: "${PROXY_PORT:=8792}" "${UP_PORT:=8791}" "${SP_BIN:?set SP_BIN}"
out="${OUT:-}"
start=$(date +%s.%N)
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost \
  "$SP_BIN" "$@" --cwd "$dir" --api-url "http://127.0.0.1:$PROXY_PORT" --api-token tok --org o \
  --patch-server-url "http://127.0.0.1:$UP_PORT" \
  > "${out:-/dev/stdout}${out:+.stdout}" 2> "${out:-/dev/stderr}${out:+.stderr}"
code=$?
end=$(date +%s.%N)
printf 'exit %d %.1fs\n' "$code" "$(echo "$end - $start" | bc)"
