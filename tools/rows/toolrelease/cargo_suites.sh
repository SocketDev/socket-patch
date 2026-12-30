#!/bin/bash
# cargo_suites.sh <repo> <out-dir> <toolchain>: the five real-cargo suites CI's cargo matrix runs, under one rustup
# toolchain with its own lock version (CI's `stable` leg pins lock v2), from built test binaries
# (`cargo test -p socket-patch-cli --test <suite> ... --no-run` first). Prints each suite's result line.
set -u
REPO=$1; OUT=$2; TC=$3; mkdir -p "$OUT"
cd "$REPO/crates/socket-patch-cli" || exit 1
export CARGO_MANIFEST_DIR="$PWD" SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1
export SOCKET_PATCH_CARGO_E2E_REQUIRED=1 SOCKET_PATCH_CARGO_E2E_TOOLCHAIN=$TC NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
for suite in e2e_redirect_cargo_build e2e_redirect_cargo_shapes e2e_vendor_cargo_build mode_migration_cargo e2e_safety_cargo_build; do
  bin=$(ls -t "$REPO"/target/debug/deps/$suite-* | grep -v '\.d$' | head -1)
  flag=""; [ $suite = e2e_safety_cargo_build ] && flag="--ignored"
  "$bin" $flag > "$OUT/$suite-$TC.log" 2>&1; code=$?
  echo "$suite [$TC] exit=$code $(grep -E '^test result' "$OUT/$suite-$TC.log" | tail -1)"
  grep -E '^test .* (FAILED|failed)$' "$OUT/$suite-$TC.log" | head -20
done
