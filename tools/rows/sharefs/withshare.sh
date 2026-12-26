#!/bin/sh
# withshare.sh <back> <mnt> KNOB=value... -- command...
# Mounts sharefs.py with the knobs, runs the command, unmounts. Stops if the mount fails.
set -u
here=$(dirname "$0"); back=$1; mnt=$2; shift 2
knobs=""
while [ "$1" != "--" ]; do knobs="$knobs $1"; shift; done; shift
mountpoint -q "$mnt" && { echo "$mnt is already a mount" >&2; exit 2; }
mkdir -p "$back" "$mnt" || exit 2
env $knobs python3 "$here/sharefs.py" "$back" "$mnt" > "$back.fs.out" 2>&1 &
fs=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do mountpoint -q "$mnt" && break; sleep 0.25; done
mountpoint -q "$mnt" || { echo "mount failed" >&2; cat "$back.fs.out" >&2; exit 2; }
"$@"; code=$?
fusermount -u "$mnt"; wait $fs 2>/dev/null
grep -q Traceback "$back.fs.out" && echo "sharefs.py raised: see $back.fs.out" >&2
exit $code
