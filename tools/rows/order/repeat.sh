#!/bin/bash
# repeat.sh <n> <tree> <label> <args...>: run the CLI <n> times, each in a fresh copy of <tree>,
# and count the distinct stdouts and stderrs (timestamps, ids and the copy's path normalized).
# BIN names the CLI; W a work directory. Prints one line: <label> exit=<codes> stdout=<k> distinct stderr=<k> distinct.
n=$1; tree=$2; label=$3; shift 3
mkdir -p $W/rep; codes=""
for i in $(seq 1 $n); do
  d=$W/rep/$label.copy; rm -rf $d; cp -a $tree $d
  (cd $d && "$BIN" "$@" > $W/rep/$label.$i.out 2> $W/rep/$label.$i.err); codes="$codes $?"
  for f in out err; do
    sed -E -e 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9:]+)/<ts>/g' -e 's/urn:uuid:[0-9a-f-]+/<urn>/g' -e 's#https://socket.dev/vex/[A-Za-z0-9_./-]+#<vexid>#g' -e 's/[0-9]+(\.[0-9]+)? ?(ms|s)\b/<dur>/g' $W/rep/$label.$i.$f > $W/rep/$label.$i.$f.n
  done
done
o=$(for i in $(seq 1 $n); do sha256sum < $W/rep/$label.$i.out.n; done | sort -u | wc -l)
e=$(for i in $(seq 1 $n); do sha256sum < $W/rep/$label.$i.err.n; done | sort -u | wc -l)
codes=$(echo $codes | tr ' ' '\n' | sort -u | tr '\n' ' ')
echo "$label: exit=$codes stdout=$o distinct stderr=$e distinct (of $n)"
