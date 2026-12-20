#!/bin/bash
# sp.sh <dir> <args>: the CLI in <dir> against the hosted stand-in, clean environment.
# env: BIN (the CLI), PORT (hapi.py's), ROW_HOME (a HOME for the run)
d=$1; shift
env -i PATH="$PATH" HOME="${ROW_HOME:?}" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 CI=1 \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  "${BIN:?}" "$@" --cwd "$d" --api-url http://127.0.0.1:${PORT:?} --api-token tok --org o \
  --patch-server-url http://127.0.0.1:$PORT 2>&1 | grep -v 'api-token\|Got: tok'
echo "exit=${PIPESTATUS[0]}"
