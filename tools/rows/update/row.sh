#!/bin/bash
# row.sh <tool> <label> <from-snapshot> <mode> [extra scan args...]: one more row on a finished wd.sh directory
# (run up.sh first). Writes <label>.json/.err and the snapshot w-<label>.
: "${W:?}"
tool=$1; label=$2; from=$3; mode=$4; shift 4
d=$W/$tool; cd "$d" || exit 1
work=$(grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' cmd.sh | cut -d= -f2)
find "$work" -mindepth 1 -delete; cp -a "$d/$from/." "$work/"
echo "$mode" > mode
cmd=$(cat cmd.sh)
[ $# -gt 0 ] && cmd="$cmd $*"
bash -c "$cmd" > "$label.json" 2> "$label.err"; echo "$tool $label: exit $?"
[ -d "$d/w-$label" ] && find "$d/w-$label" -delete; cp -a "$work" "$d/w-$label"
