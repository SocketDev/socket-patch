#!/bin/bash
# sp.sh <cwd> args...: the built CLI, hermetic env, in <cwd>. Prints exit, stdout, stderr.
cwd=$1; shift
cd "$cwd"
env -i PATH="$PATH" HOME="$PWD/.home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_OFFLINE=1 ${EXTRA_ENV} \
  "${SP_BIN:-/home/user/socket-patch/target/debug/socket-patch}" "$@" >"$OLDPWD/.out" 2>"$OLDPWD/.err"
code=$?
cd "$OLDPWD"
echo "exit=$code"
echo "--- stdout"; cat .out
echo "--- stderr"; cat .err
