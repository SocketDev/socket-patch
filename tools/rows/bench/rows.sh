#!/bin/bash
# rows.sh <pm> <staged-project> <token> [purl]: each command from a fresh copy of the staged
# project (and of that project after a wet hosted scan); prints exit code and the number of
# stdout/stderr lines that hold <token>.
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
pm=$1; staged=$2; tok=$3; purl=$4
tag=$(basename $staged)
out=$S/runs/$pm-$tag; mkdir -p $out
n=0
row() { # row <state-dir> <label> args...
  local state=$1 label=$2; shift 2
  n=$((n+1)); local d=$out/p$n; cp -a $state $d
  $HERE/sp.sh $pm $d "$@" > $out/$n.out 2> $out/$n.err; local rc=$?
  local so=$(grep -c -F "$tok" $out/$n.out) se=$(grep -c -F "$tok" $out/$n.err)
  local wr=$(grep -rl -F "$tok" $d/.socket 2>/dev/null | wc -l)
  printf '%-3s %-7s rc=%s out=%s err=%s dotsocket=%s  %s\n' $n $label $rc $so $se $wr "$*"
}
F=$staged
row $F fresh scan --json
row $F fresh scan --yes
row $F fresh scan --dry-run
row $F fresh scan --dry-run --json
row $F fresh scan --mode vendored --yes
row $F fresh scan --mode vendored --yes --json
row $F fresh scan --mode vendored --dry-run
row $F fresh scan --mode agent --yes
row $F fresh scan --mode agent --yes --json
row $F fresh vex
row $F fresh vex --verbose
row $F fresh list
row $F fresh list --json
row $F fresh apply
row $F fresh repair
row $F fresh vendor --yes
[ -n "$purl" ] && row $F fresh get "$purl" --yes
[ -n "$purl" ] && row $F fresh get "$purl" --yes --mode vendored
# the hosted state
H=$out/hosted; cp -a $staged $H; $HERE/sp.sh $pm $H scan --json > $out/hosted.out 2> $out/hosted.err
row $H hosted scan --json
row $H hosted scan --yes
row $H hosted vex
row $H hosted vex --verbose
row $H hosted list
row $H hosted rollback --yes
row $H hosted rollback --yes --json
[ -n "$purl" ] && row $H hosted remove "$purl" --yes
row $H hosted vendor --yes
row $H hosted vendor --yes --json
row $H hosted vendor --dry-run
row $H hosted vendor --check
row $H hosted scan --mode vendored --yes
row $H hosted scan --mode vendored --yes --json
row $H hosted scan --mode agent --yes
row $H hosted repair
# the vendored state
V=$out/vendored; cp -a $staged $V; $HERE/sp.sh $pm $V scan --mode vendored --yes --json > $out/vendored.out 2> $out/vendored.err
row $V vendrd scan --mode vendored --yes
row $V vendrd vendor --check
row $V vendrd vendor --revert --yes
row $V vendrd vex
row $V vendrd scan --yes
row $V vendrd scan --yes --json
row $V vendrd repair
row $V vendrd rollback --yes
