#!/bin/bash
# groups4.sh <repository> <test binary> <out dir>
# Each mutant of mutate4.py over the tests of its own area (README.md,
# "01-02 05Z"); prints one line per mutant: how many tests fail, and the
# first three. A mutant with 0 failures goes over the whole suite next.
repo=$1; bin=$2; out=$3; here=$(cd "$(dirname "$0")" && pwd)
run() { # <filter words> -- <mutants...>
  filters=(); while [ "$1" != -- ]; do filters+=("$1"); shift; done; shift
  for n in "$@"; do
    "$here/run.sh" "$repo" "$bin" "$out" "$n" "${filters[@]}" > "$out/$n.sum" 2>&1
    failed=$(grep -c '^   ' "$out/$n.sum")
    printf 'MUT %3s  %2s failed  %s\n' "$n" "$failed" "$(grep '^   ' "$out/$n.sum" | head -3 | sed 's/^ *//; s/.*:://' | tr '\n' ' ')"
  done
}
mkdir -p "$out"
run lock_inventory -- 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 181 182 183 184 185 186 187 188
run redirect equivalence hosted composer pnpm golden maven -- 200 201 202 203 204 205 206 207
