#!/bin/bash
# gorow.sh <work-dir> <shape>: agent-mode Go `apply` and `rollback` with a
# level of `.socket/go-patches` that is a link. ROWS_HOME holds `sp-main`
# (BIN=<name> runs another binary of it).
#   real      no link (the control)
#   base      .socket/go-patches -> ../../other-app/.socket/go-patches
#   level     .socket/go-patches/example.com -> the other project's
#   leaf      the copy directory itself is the link
# The other project keeps its own patched copy of the module and a NOTES.md.
# Prints each command's exit code and output, and what changed in the other
# project after each.
set -uo pipefail
S=${ROWS_HOME:?a work directory}; HERE=$(cd "$(dirname "$0")" && pwd)
BIN=$S/${BIN:-sp-main}; d=$1; shape=${2:-base}
rm -rf "$d"; "$HERE/mkgo.sh" "$d" >/dev/null; d=$(cd "$d" && pwd)
other=$d/other-app/.socket/go-patches; mkdir -p "$other/example.com/upstream@v1.0.0"
printf 'module example.com/upstream\n\ngo 1.21\n' > "$other/example.com/upstream@v1.0.0/go.mod"
printf 'package upstream\n\nfunc Greeting() string { return "THE OTHER PROJECT" }\n' > "$other/example.com/upstream@v1.0.0/lib.go"
echo "the other project's notes" > "$other/example.com/upstream@v1.0.0/NOTES.md"
sock=$d/consumer/.socket
case $shape in
  real) ;;
  base) ln -s ../../other-app/.socket/go-patches "$sock/go-patches" ;;
  level) mkdir -p "$sock/go-patches"; ln -s ../../../other-app/.socket/go-patches/example.com "$sock/go-patches/example.com" ;;
  leaf) mkdir -p "$sock/go-patches/example.com"; ln -s "../../../../other-app/.socket/go-patches/example.com/upstream@v1.0.0" "$sock/go-patches/example.com/upstream@v1.0.0" ;;
esac
snap() { (cd "$d/other-app" && find . \( -type f -o -type l \) | sort | while read -r f; do echo "$f $(sha256sum < "$f" | cut -c1-12)"; done); }
snap > "$d/other.before"
for cmd in "apply --offline --ecosystems golang" "apply --check --offline --ecosystems golang" "rollback --offline --yes --ecosystems golang"; do
  out=$(cd "$d/consumer" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 GOMODCACHE="$d/modcache" HOME="$d/home" GOFLAGS= GOTOOLCHAIN=local "$BIN" $cmd 2>&1); code=$?
  echo "\$ socket-patch $cmd        (exit $code)"; echo "$out" | sed '/^$/d; s/^/  /'
  snap > "$d/other.now"
  if diff -q "$d/other.before" "$d/other.now" >/dev/null; then echo "  the other project: unchanged"; else echo "  the other project:"; diff "$d/other.before" "$d/other.now" | grep '^[<>]' | sed 's/^/    /'; fi
done
echo "the other project's lib.go: $(tail -1 "$other/example.com/upstream@v1.0.0/lib.go" 2>/dev/null)"
