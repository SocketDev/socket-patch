#!/bin/bash
# Build the CLI at each revision in one worktree; keep each binary.
S=${PAIR_HOME:?a work directory that holds bin/ and the worktree pair/}
cd $S/pair || exit 1
for pair in "pre2804:0fcf73da" "at2804:64cc572e" "pre2805:fd27b393" "pre2801:2083df98" "at2801:6eb0230c" "pre2807:11aae54d" "at2807:aa08cf75"; do
  label=${pair%%:*}; rev=${pair##*:}
  git checkout -q --detach $rev || { echo "CHECKOUT FAIL $label"; continue; }
  start=$(date +%s)
  if CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build -p socket-patch-cli > $S/chain-$label.log 2>&1; then
    cp target/debug/socket-patch $S/bin/sp-$label
    echo "BUILT $label $rev in $(( $(date +%s) - start ))s at $(date -u +%H:%M:%SZ)"
  else
    echo "BUILD FAIL $label $rev"
  fi
done
echo CHAIN DONE
