#!/bin/bash
# run.sh <repo> <sbt.version> <seed dir> <stand-in bin/sbt> <log> <suite> [test filter and flags...]
# Runs a built real-sbt suite (cargo test -p socket-patch-cli --test e2e_sbt_build
# --test e2e_sbt_vendor_build --no-run) on one sbt release through the stand-in runner.
# THREADS (default 2) flows at a time. The suites assert nothing about the version they
# ran; the log's "welcome to sbt <v>" lines (--nocapture) and the fixture's
# project/build.properties are the witness.
set -u
REPO=$1; V=$2; SEED=$3; SBT=$4; LOG=$5; SUITE=$6; shift 6
BIN=$(ls -t "$REPO"/target/debug/deps/${SUITE}-* 2>/dev/null | grep -v '\.d$' | head -1)
[ -x "$BIN" ] || { echo "no built $SUITE"; exit 2; }
cd "$REPO/crates/socket-patch-cli" || exit 2
env CARGO_MANIFEST_DIR="$PWD" SOCKET_PATCH_SBT_E2E_SBT="$SBT" SOCKET_PATCH_SBT_E2E_VERSION="$V" \
  SOCKET_PATCH_SBT_E2E_REQUIRED=1 SOCKET_PATCH_SBT_E2E_SEED="$SEED" \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost \
  "$BIN" --include-ignored --test-threads "${THREADS:-2}" "$@" > "$LOG" 2>&1
code=$?
echo "[$SUITE on sbt $V] exit $code: $(grep -E '^test result' "$LOG" | tail -1)"
grep -E '^test .* \.\.\. ' "$LOG" | sed 's/^/  /'
exit $code
