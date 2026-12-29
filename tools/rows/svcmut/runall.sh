#!/bin/bash
# runall.sh <repo> <build log with cargo's "Executable" lines> <out dir> [SP_MUT value] [extra test-binary args]
# Runs every test executable of the CLI and core crates once (each from its
# crate directory, as cargo does), with SP_MUT set when given, and writes
# <out>/<name>.log plus <out>/FAILED (one "<binary> <test>" per failure) and
# <out>/SUMMARY (a line per binary).
REPO=$1; LOG=$2; OUT=$3; MUT=${4:-}; shift 4 2>/dev/null
mkdir -p "$OUT"; : > "$OUT/FAILED"; : > "$OUT/SUMMARY"
export NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
grep -o 'Executable [^(]*(target/debug/deps/[^)]*)' "$LOG" | sed 's/Executable //; s/ (/ /; s/)$//' | sort -u -k2 | while read -r kind src exe; do
  [ -z "$exe" ] && { exe=$src; src=$kind; }
  name=$(basename "$exe")
  case "$name" in socket_patch_core-*|api_*|crawler*|binary_fetch*|blob_fetcher*|child_deadline*|fuzzy_match*|global_probe*|hosted_inventory*|package_e2e*|pnpm_hosted*|poetry_hosted*|proxy_batch*|redirect_*|rollback_new_file*|telemetry_helpers*|update_state_env*|upstream_restore*|uv_hosted*|vlt_locks*) crate=socket-patch-core;; *) crate=socket-patch-cli;; esac
  [ -x "$REPO/$exe" ] || { echo "$name MISSING" >> "$OUT/SUMMARY"; continue; }
  start=$(date +%s)
  (cd "$REPO/crates/$crate" && env ${MUT:+SP_MUT=$MUT} CARGO_MANIFEST_DIR="$REPO/crates/$crate" timeout 1200 "$REPO/$exe" "$@" > "$OUT/$name.log" 2>&1)
  code=$?
  grep -E '^test .* \.\.\. FAILED|^test .* has been running' "$OUT/$name.log" | grep FAILED | sed "s|^test |$name |; s| \.\.\. FAILED||" >> "$OUT/FAILED"
  echo "$name exit=$code $(( $(date +%s) - start ))s $(grep -E '^test result' "$OUT/$name.log" | tail -1 | sed 's/; 0 measured.*//')" >> "$OUT/SUMMARY"
done
echo DONE >> "$OUT/SUMMARY"
