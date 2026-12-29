#!/bin/bash
# spp.sh <project dir> <socket-patch args...>: the CLI (SP_BIN) with no token,
# on the public proxy's routes: --proxy-url at proxyroutes.py (PROXY_PORT,
# default 8794) and --patch-server-url at the upstream (UP_PORT, default
# 8793). TOKEN=1 gives a token and no --org instead (--api-url at the proxy
# too), for the organization lookup. OUT=<prefix> sends the streams to
# <prefix>.stdout and <prefix>.stderr. Prints "exit <n> <seconds>".
dir="$1"; shift
: "${PROXY_PORT:=8794}" "${UP_PORT:=8793}" "${SP_BIN:?set SP_BIN}"
out="${OUT:-}"
auth=(--proxy-url "http://127.0.0.1:$PROXY_PORT")
[ -n "${TOKEN:-}" ] && auth+=(--api-url "http://127.0.0.1:$PROXY_PORT" --api-token sktsec_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH_api)
start=$(date +%s.%N)
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy -u SOCKET_API_TOKEN -u SOCKET_ORG_SLUG \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost \
  "$SP_BIN" "$@" --cwd "$dir" "${auth[@]}" --patch-server-url "http://127.0.0.1:$UP_PORT" \
  > "${out:-/dev/stdout}${out:+.stdout}" 2> "${out:-/dev/stderr}${out:+.stderr}"
code=$?
end=$(date +%s.%N)
printf 'exit %d %.1fs\n' "$code" "$(echo "$end - $start" | bc)"
