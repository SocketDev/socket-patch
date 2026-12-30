#!/bin/bash
# usage: run.sh <repo> <core lib test binary> <vlt version> <vlt.js> <out dir> [n ...]     (default: 1..24)
# For each mutant: core's unit tests of the vlt backend (filters vendor::vlt_ vendor::npm_dir vendor::npm_flavor
# vendor::npm_common), then the real-vlt vendored suite, each with SPMUT=<n>. Mutant 0 is the control.
# Build after mutate.py:  cargo build -p socket-patch-cli; cargo test -p socket-patch-core --lib --no-run
# The CLI suites must have been built before mutate.py or after it: they start target/debug/socket-patch.
REPO=$1; CORE=$2; V=$3; JS=$4; OUT=$5; shift 5; NS=${*:-$(seq 1 24)}; mkdir -p $OUT
SUITE=$(ls -t $REPO/target/debug/deps/e2e_vendor_vlt_build-* | grep -v '\.d$' | head -1)
for n in $NS; do
  (cd $REPO/crates/socket-patch-core && SPMUT=$n NO_PROXY=127.0.0.1,localhost $CORE vendor::vlt_ vendor::npm_dir vendor::npm_flavor vendor::npm_common > $OUT/unit-$n.log 2>&1)
  u=$(grep '^test result' $OUT/unit-$n.log | sed -E 's/test result: ([a-zA-Z]+)\. ([0-9]+) passed; ([0-9]+) failed.*/\1 \2p \3f/')
  (cd $REPO/crates/socket-patch-cli && SPMUT=$n SOCKET_PATCH_VLT_E2E_JS=$JS SOCKET_PATCH_VLT_E2E_VERSION=$V SOCKET_PATCH_VLT_E2E_REQUIRED=1 LANG=C LC_ALL=C \
    SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 $SUITE --include-ignored > $OUT/suite-$n.log 2>&1)
  s=$(grep '^test result' $OUT/suite-$n.log | sed -E 's/test result: ([a-zA-Z]+)\. ([0-9]+) passed; ([0-9]+) failed.*/\1 \2p \3f/')
  verdict=SURVIVES; case "$u$s" in *FAILED*) verdict=killed;; esac
  echo "mutant $n: unit [$u] suite [$s] $verdict; first failures: $(grep -hE '^test .* FAILED$' $OUT/unit-$n.log $OUT/suite-$n.log | head -3 | sed -E 's/^test (.*) \.\.\. FAILED$/\1/' | sed -E 's/.*::(tests::)?//' | tr '\n' ' ')"
done
