#!/bin/bash
# go_suites.sh <repo> <out-dir> <go-bin-dir> <version>: the five real-go suites under the `go` in <go-bin-dir>
# (GOTOOLCHAIN=local, so no step switches release), from built test binaries (`cargo test -p socket-patch-cli
# --test e2e_golang_hosted_build --test e2e_vendor_golang_build --test e2e_golang_build --test
# e2e_golang_workspace_build --test e2e_golang_hosted_state --no-run` first). <version> is what
# `go version` must print after "go" (1.27.5, 1.28rc1). Prints each suite's result line and its failed tests.
# A release candidate: `GOTOOLCHAIN=go1.28rc1 go version` downloads it from the module proxy into
# $GOMODCACHE/golang.org/toolchain@v0.0.1-go1.28rc1.linux-amd64/bin.
set -u
REPO=$1; OUT=$2; GOBIN_DIR=$3; GV=$4; mkdir -p "$OUT"
cd "$REPO/crates/socket-patch-cli" || exit 1
export CARGO_MANIFEST_DIR="$PWD" SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1
export PATH="$GOBIN_DIR:$PATH" GOTOOLCHAIN=local SOCKET_PATCH_GO_E2E_VERSION=$GV SOCKET_PATCH_GO_E2E_REQUIRED=1
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
echo "$(go version)"
for suite in e2e_golang_build e2e_golang_hosted_build e2e_golang_hosted_state e2e_golang_workspace_build e2e_vendor_golang_build; do
  bin=$(ls -t "$REPO"/target/debug/deps/$suite-* | grep -v '\.d$' | head -1)
  "$bin" --include-ignored > "$OUT/$suite-$GV.log" 2>&1; code=$?
  echo "$suite [$GV] exit=$code $(grep -E '^test result' "$OUT/$suite-$GV.log" | tail -1)"
  grep -E '^test .* \.\.\. FAILED$' "$OUT/$suite-$GV.log" | sort > "$OUT/$suite-$GV.failed"; cat "$OUT/$suite-$GV.failed"
done
