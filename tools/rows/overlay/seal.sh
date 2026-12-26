#!/bin/bash
# seal.sh <state> <mnt>: make everything now on <mnt> a lower layer and put a
# new, empty upper layer over it (what the next Dockerfile RUN, or a container
# started from the image, sees). The first call mounts an empty stack.
# Layer names are relative to <state> so the option string stays short.
set -e
S=$1; M=$2
mkdir -p "$S/base" "$M"
cd "$S"
n=$(cat n 2>/dev/null || echo 0)
lowers=$(cat lowers 2>/dev/null || echo base)
if [ "$n" -gt 0 ]; then lowers="u$n:$lowers"; fi
if mountpoint -q "$M"; then umount -l "$M"; fi
n=$((n+1))
mkdir -p "u$n" "w$n"
mount -t overlay overlay -o "lowerdir=$lowers,upperdir=u$n,workdir=w$n${OVL_OPTS:+,$OVL_OPTS}" "$M"
echo "$n" > n; echo "$lowers" > lowers
