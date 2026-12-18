#!/bin/bash
# Rows for #2949: a vlt store path that holds a git URL's credential.
#   rows.sh <socket-patch binary> <scratch dir>
# Each row stages a fresh project (stage.py), optionally patches it, runs
# one command and counts the output lines that hold the made-up token.
set -u
BIN=$1; OUT=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
T=s3cr3tT0kenValue123; n=0
row() {
  state=$1; shift; n=$((n+1)); d=$OUT/$n; rm -rf "$d"; python3 -I "$HERE/stage.py" "$d"; cd "$d" || exit 1
  [ "$state" = patched ] && "$BIN" apply --offline >/dev/null 2>&1
  "$BIN" "$@" > out.txt 2> err.txt
  echo "$state | $* | exit=$? stdout=$(grep -c $T out.txt) stderr=$(grep -c $T err.txt)"
}
mkdir -p "$OUT"
for st in pristine patched; do
  row $st apply --offline; row $st apply --offline --json; row $st apply --offline --dry-run
  row $st apply --offline --verbose; row $st apply --check --offline
  row $st rollback --offline; row $st rollback --offline --json; row $st rollback --offline --dry-run --json
  row $st remove pkg:npm/left-pad@1.3.0 --offline --json --yes; row $st repair --offline --json; row $st list --json
done
