#!/bin/bash
# runone.sh <repo> <build log with cargo's "Executable" lines> <out dir> [extra test-binary args]
# svcmut/runall.sh with every test executable under `taskset -c <n>`: the test binary and each
# socket-patch it starts see one CPU (`available_parallelism` 1: one tokio worker, one walk
# thread, one test thread). LANES (default 4) executables run at once, one per CPU. PIN=0 runs
# the same lanes unpinned, for a control. Writes <out>/<name>.log, <out>/FAILED and <out>/SUMMARY.
REPO=$1; LOG=$2; OUT=$3; shift 3
LANES=${LANES:-4}; PIN=${PIN:-1}
mkdir -p "$OUT"; : > "$OUT/FAILED"; : > "$OUT/SUMMARY"
export NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
grep -o 'Executable [^(]*(target/debug/deps/[^)]*)' "$LOG" | sed 's/.*(//; s/)$//' | sort -u > "$OUT/exes"
lane() {
  n=$1; shift; i=0
  while read -r exe; do
    i=$((i+1)); [ $(( i % LANES )) -eq "$n" ] || continue
    name=$(basename "$exe")
    case "$name" in socket_patch_core-*) crate=socket-patch-core;; *) crate=socket-patch-cli;; esac
    [ -x "$REPO/$exe" ] || { echo "$name MISSING" >> "$OUT/SUMMARY"; continue; }
    start=$(date +%s)
    if [ "$PIN" = 1 ]; then pre="taskset -c $n"; else pre=""; fi
    (cd "$REPO/crates/$crate" && env CARGO_MANIFEST_DIR="$REPO/crates/$crate" timeout -s KILL 1800 $pre "$REPO/$exe" "$@" > "$OUT/$name.log" 2>&1)
    code=$?
    grep -E '^test .* \.\.\. FAILED' "$OUT/$name.log" | sed "s|^test |$name |; s| \.\.\. FAILED||" >> "$OUT/FAILED"
    echo "$name exit=$code $(( $(date +%s) - start ))s $(grep -E '^test result' "$OUT/$name.log" | tail -1 | sed 's/; 0 measured.*//')" >> "$OUT/SUMMARY"
  done < "$OUT/exes"
}
for n in $(seq 0 $((LANES-1))); do lane "$n" "$@" & done; wait
echo DONE >> "$OUT/SUMMARY"
