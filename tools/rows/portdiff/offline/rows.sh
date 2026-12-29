#!/usr/bin/env bash
# rows.sh <cli> <port>: which hosts a run reaches under each spelling of the
# offline switch and of the two opt-outs. Run from an empty directory; the
# sink (sink.py <port> <log>) is started and stopped here.
set -u
cli=$1; port=$2; here=$(cd "$(dirname "$0")" && pwd); work=$(mktemp -d)
python3 "$here/sink.py" "$port" "$work/req.log" & sink=$!
sleep 0.5
row() {
  label=$1; shift; : > "$work/req.log"; rm -rf "$work/state"
  env -u CI -u GITHUB_ACTIONS NO_PROXY=127.0.0.1,localhost SOCKET_NO_CONFIG=1 \
    SOCKET_UPDATE_NOTIFIER_FORCE=1 SOCKET_UPDATE_BASE_URL=http://127.0.0.1:$port \
    SOCKET_UPDATE_STATE_DIR="$work/state" SOCKET_API_URL=http://127.0.0.1:$port \
    SOCKET_PROXY_URL=http://127.0.0.1:$port SOCKET_TELEMETRY_GRACE_MS=1500 \
    SOCKET_UPDATE_GRACE_MS=1500 "$@" >/dev/null 2>"$work/err.log"
  code=$?; sleep 0.3
  printf '%-34s exit %s  requests: %s\n' "$label" "$code" "$(tr '\n' ' ' < "$work/req.log" | cut -c1-110)"
}
row "control (online)" "$cli" list
for v in 1 yes On t; do row "SOCKET_OFFLINE=$v" env SOCKET_OFFLINE=$v "$cli" list; done
row "--offline" "$cli" list --offline
row "SOCKET_NO_UPDATE_CHECK=yes" env SOCKET_NO_UPDATE_CHECK=yes "$cli" list
row "SOCKET_TELEMETRY_DISABLED=yes" env SOCKET_TELEMETRY_DISABLED=yes "$cli" list
row "SOCKET_OFFLINE=yes, bad flag" env SOCKET_OFFLINE=yes "$cli" list --no-such-flag
row "online, bad flag" "$cli" list --no-such-flag
row "SOCKET_OFFLINE=yes --version" env SOCKET_OFFLINE=yes "$cli" --version
row "SOCKET_OFFLINE=yes apply" env SOCKET_OFFLINE=yes "$cli" apply
row "online apply" "$cli" apply
kill "$sink"
