#!/bin/sh
# sweep.sh <label> KNOB=value...   mounts sharefs with the knobs, runs the sweep's three
# modes with TMPDIR on the mount, unmounts, and diffs each against the plain run.
set -u
SP=${SP:?}; BIN=${BIN:?}; label=$1; shift   # SP: a work directory holding sharefs/ and out/plain.<mode>.txt; BIN: the built scratch test
cd "$SP/sharefs" || exit 1
mountpoint -q mnt && { echo "mnt is still mounted"; exit 1; }
rm -rf back; mkdir -p back mnt
rm -f "log.$label.txt"
env "$@" LOG="$SP/sharefs/log.$label.txt" python3 sharefs.py back mnt > "fs.$label.out" 2>&1 &
fs=$!
for i in 1 2 3 4 5 6 7 8 9 10; do mountpoint -q mnt && break; sleep 0.3; done
mountpoint -q mnt || { echo "mount failed"; cat "fs.$label.out"; exit 1; }
cd /home/user/socket-patch/crates/socket-patch-cli || exit 1
for m in ${MODES:-agent vendored tampered}; do
  TMPDIR="$SP/sharefs/mnt" SCRATCH_MODE=$m ${SCRATCH_ECO:+SCRATCH_ECO=$SCRATCH_ECO} "$BIN" scratch_sweep --ignored --exact --nocapture \
    > "$SP/out/$label.$m.txt" 2> "$SP/out/$label.$m.err"
  echo "$label $m: exit $? lines $(wc -l < "$SP/out/$label.$m.txt") differing $(diff "$SP/out/plain.$m.txt" "$SP/out/$label.$m.txt" | grep -c '^>')"
done
fusermount -u "$SP/sharefs/mnt"; wait $fs 2>/dev/null
echo "refused or ignored calls: $(wc -l < "$SP/sharefs/log.$label.txt" 2>/dev/null || echo 0); fs errors: $(grep -c Traceback "$SP/sharefs/fs.$label.out")"
