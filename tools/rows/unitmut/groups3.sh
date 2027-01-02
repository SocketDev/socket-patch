#!/bin/bash
# groups3.sh <repository> <test binary> <out dir>
# Each mutant of mutate3.py over the tests of its own area (README.md,
# "01-02 03Z"); prints one line per mutant: how many tests fail, and the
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
run sbt -- 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97
run lock_inventory -- 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119
run pnpm -- 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149
run jvm_cache maven_crawler ivy_cache coursier gradle_cache -- 150 151 152 153 154 155 156 157
