#!/bin/bash
# drive.sh <repo> <project> <env: K=V|K=V> <args separated by |>
# Runs one socket-patch command through the suites' stand-in for the patch
# service (scratch_drive.rs, built with
# `cargo test -p socket-patch-cli --test scratch_drive --no-run`).
REPO=$1; shift
DRV=$(ls -t "$REPO"/target/debug/deps/scratch_drive-* | grep -v '\.d$' | head -1)
cd "$REPO/crates/socket-patch-cli" && SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 \
  SCRATCH_PROJ="$1" SCRATCH_ENV="$2" SCRATCH_ARGS="$3" CARGO_MANIFEST_DIR="$REPO/crates/socket-patch-cli" \
  "$DRV" --ignored --exact scratch_run --nocapture 2>&1 | sed -n '/^SCRATCH exit/,/^test scratch_run/p' | grep -v '^test scratch_run'
