#!/bin/bash
# row.sh <uid> <tree> <subdir> <args...>: run the CLI as <uid> in <tree>/mono/<subdir>; prints exit, stdout, stderr.
uid=$1; tree=$2; sub=$3; shift 3
W=${ROWS_W:-/mnt/sprows}; CLI=${CLI:-/home/user/socket-patch/target/debug/socket-patch}
cd "$W/$tree/mono/$sub" || exit 9
setpriv --reuid=$uid --regid=$uid --clear-groups env -i PATH="$PATH" HOME="$W/$tree/home" \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1 NO_PROXY=127.0.0.1,localhost \
  "$CLI" "$@" > "$W/out.$$" 2> "$W/err.$$"
echo "exit=$?"
echo "--- stdout"; cat "$W/out.$$"; echo "--- stderr"; cat "$W/err.$$"; rm -f "$W/out.$$" "$W/err.$$"
