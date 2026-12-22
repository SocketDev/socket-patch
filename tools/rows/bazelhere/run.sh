#!/bin/bash
# Run real-Bazel tests of e2e_bazel_build in the cloud sandbox.
#   run.sh <repo> <bazel release> <cache name> <log> <exact test name>...
# Needs: scripts/install-bazel.sh <release> <scratch>/bazel-bin, the test
# target built (cargo test -p socket-patch-cli --test e2e_bazel_build --no-run),
# and rc.sh on <repo> <fixture>.
set -uo pipefail
repo=$1; rel=$2; cache=$3; log=$4; shift 4
here=$(cd "$(dirname "$0")/../.." && pwd)
bin=$(ls -t "$repo"/target/debug/deps/e2e_bazel_build-* | grep -v '\.d$' | head -1)
export SOCKET_PATCH_BAZEL_E2E_BAZEL=$here/bazel-bin/bazel-$rel-linux-x86_64
export SOCKET_PATCH_BAZEL_E2E_REQUIRED=1 SOCKET_PATCH_BAZEL_E2E_VERSION=$rel
export SOCKET_PATCH_BAZEL_E2E_REPO_CACHE=$here/bazel-repos-$cache
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
mkdir -p "$SOCKET_PATCH_BAZEL_E2E_REPO_CACHE"
cd "$repo/crates/socket-patch-cli"
"$bin" --ignored --exact "$@" --test-threads=${THREADS:-1} --nocapture > "$log" 2>&1
echo "exit=$?" >> "$log"
grep -E '^test .* \.\.\. |^test result|^exit=' "$log"
