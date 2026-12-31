#!/bin/bash
# run.sh <repo> <work dir>: what the default test suites execute, as LCOV.
# Builds the CLI's test executables and the core unit tests with -C instrument-coverage (in the
# repo's own target/, which is rebuilt), runs each executable once (../onecpu/runone.sh, unpinned),
# and exports <work>/all.lcov (production files) and <work>/tests.lcov (the test files).
# Needs the llvm-tools component of the repo's toolchain: rustup component add llvm-tools-preview.
set -u
REPO=$1; W=$2; HERE=$(cd "$(dirname "$0")" && pwd)
B=$(cd "$REPO" && rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
mkdir -p "$W/raw"
export RUSTFLAGS="-C instrument-coverage" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cd "$REPO"
LLVM_PROFILE_FILE=/dev/null cargo test -p socket-patch-cli --no-run > "$W/build-cli.log" 2>&1
PIN=0 LANES=4 LLVM_PROFILE_FILE="$W/raw/cli-%8m.profraw" bash "$HERE/../onecpu/runone.sh" "$REPO" "$W/build-cli.log" "$W/out"
LLVM_PROFILE_FILE=/dev/null cargo test -p socket-patch-core --lib --no-run > "$W/build-core.log" 2>&1
core=$(grep -o 'target/debug/deps/socket_patch_core-[0-9a-f]*' "$W/build-core.log" | tail -1)
(cd crates/socket-patch-core && NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  CARGO_MANIFEST_DIR=$PWD LLVM_PROFILE_FILE="$W/raw/core-%8m.profraw" "$REPO/$core" > "$W/core-test.log" 2>&1)
"$B/llvm-profdata" merge -sparse --failure-mode=warn "$W"/raw/*.profraw -o "$W/all.profdata"
objs=$(sed "s|^|-object $REPO/|" "$W/out/exes" | tr '\n' ' ')
"$B/llvm-cov" export -format=lcov -instr-profile "$W/all.profdata" target/debug/socket-patch $objs -object "$core" \
  --ignore-filename-regex='(/\.cargo/|/rustc/|/crates/socket-patch-cli/tests/|/crates/socket-patch-bench/)' > "$W/all.lcov" 2> "$W/all-export.err"
"$B/llvm-cov" export -format=lcov -instr-profile "$W/all.profdata" target/debug/socket-patch $objs -object "$core" \
  --ignore-filename-regex='(/\.cargo/|/rustc/|/crates/socket-patch-bench/|/crates/socket-patch-c[a-z]+/src/)' > "$W/tests.lcov" 2> "$W/tests-export.err"
# Children started with a cleared environment write default_*.profraw into their cwd: remove them.
find crates -name 'default_*.profraw' -delete
echo "then: uncov.py $W/all.lcov [path...]; uncov_grep.py $W/all.lcov <regex> [path regex]; earlyret.py $W/tests.lcov $W/all.lcov"
