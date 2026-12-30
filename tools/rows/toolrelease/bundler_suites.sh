#!/bin/bash
# bundler_suites.sh <repo> <out-dir> <wrapper-dir> <bundler-version>: the two real-Bundler suites under one Bundler
# release, from built test binaries (`cargo test -p socket-patch-cli --test e2e_redirect_gem_build --test
# e2e_vendor_gem_build --no-run` first). <wrapper-dir> holds a `bundle` that runs that release (see
# tests/common/bundler_e2e.rs). Prints each suite's result line and its failed tests.
set -u
REPO=$1; OUT=$2; WRAP=$3; BV=$4; mkdir -p "$OUT"
cd "$REPO/crates/socket-patch-cli" || exit 1
export CARGO_MANIFEST_DIR="$PWD" SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1
export PATH="$WRAP:$PATH" BUNDLER_VERSION=$BV SOCKET_PATCH_BUNDLER_E2E_VERSION=$BV SOCKET_PATCH_BUNDLER_E2E_REQUIRED=1
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
for suite in e2e_vendor_gem_build e2e_redirect_gem_build; do
  bin=$(ls -t "$REPO"/target/debug/deps/$suite-* | grep -v '\.d$' | head -1)
  "$bin" --include-ignored > "$OUT/$suite-$BV.log" 2>&1; code=$?
  echo "$suite [$BV] exit=$code $(grep -E '^test result' "$OUT/$suite-$BV.log" | tail -1)"
  grep -E '^test .* \.\.\. FAILED$' "$OUT/$suite-$BV.log" | sort > "$OUT/$suite-$BV.failed"; cat "$OUT/$suite-$BV.failed"
done
