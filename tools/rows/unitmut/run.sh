#!/bin/sh
# run.sh <repository> <test binary> <out dir> <mutant> [filter...]
# One run of the core lib test binary with a mutant on ("" for none), from
# the crate's directory. Writes <out>/<mutant>.log and prints its summary
# line and the failed tests.
repo=$1; bin=$2; out=$3; n=$4; shift 4
mkdir -p "$out"
log="$out/${n:-clean}.log"
cd "$repo/crates/socket-patch-core" || exit 2
SPMUT=$n NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 \
  "$bin" "$@" > "$log" 2>&1
echo "== SPMUT=${n:-none} $* -> exit $?"
grep -E '^test result' "$log"
grep -E '^test .* FAILED$' "$log" | sed 's/^test /   /; s/ \.\.\. FAILED$//' | head -40
