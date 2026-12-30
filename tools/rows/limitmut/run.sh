#!/bin/bash
# run.sh <core lib test binary> <repo> <out-dir> [mutant ...]: each mutant of mutate.py against the unit tests
# of the modules that hold the limits (FILTER), from crates/socket-patch-core. Prints one line per mutant:
# killed (and by how many tests, the first three by name) or SURVIVED. FULL=1 runs the whole lib suite.
BIN=$(realpath "$1"); REPO=$(realpath "$2"); OUT=$(realpath -m "$3"); shift 3; mkdir -p "$OUT"
FILTER=${FILTER:-patch::archive_limits patch::package vendor::verify vendor::registry_fetch utils::digest utils::zip_entry patch::jar_members utils::http vendor::tests vendor::common}
[ -n "${FULL:-}" ] && FILTER=""
cd "$REPO/crates/socket-patch-core" || exit 1
export NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
for n in ${*:-0 $(seq 1 36)}; do
  log=$OUT/m$n${FULL:+-full}.log
  if [ "$n" = 0 ]; then env -u SPMUT timeout 1500 "$BIN" $FILTER > "$log" 2>&1; else SPMUT=$n timeout 1500 "$BIN" $FILTER > "$log" 2>&1; fi; rc=$?
  res=$(grep -E '^test result:' "$log" | tail -1 | sed -E 's/^test result: //; s/; finished.*//')
  failed=$(grep -E '^test .* \.\.\. FAILED$' "$log" | sed -E 's/^test (.*) \.\.\. FAILED$/\1/')
  nf=$(printf '%s' "$failed" | grep -c .)
  if [ "$n" = 0 ]; then printf 'baseline   exit %s  %s\n' "$rc" "$res"
  elif [ "$rc" = 0 ]; then printf 'mutant %-3s SURVIVED  %s\n' "$n" "$res"
  else printf 'mutant %-3s killed by %s: %s%s\n' "$n" "$nf" "$(printf '%s' "$failed" | head -3 | tr '\n' ' ')" "$([ -z "$res" ] && echo ' (no result line: abort or timeout, exit '$rc')')"; fi
done
