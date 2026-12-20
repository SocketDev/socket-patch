#!/bin/bash
# row.sh <work-dir> <cli>: the installed-tool check of a global Go apply
# (`go_installed_tool_stale`, #422) against real `go install`. Tools are
# installed before the patch in the directories `go install` writes to
# (bin/, the cross-compiled bin/<goos>_<goarch>/, a GOBIN), then
# `apply -g`, the printed remedy, and `vex -g` before and after it.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); BIN=$2
D=$("$HERE/mk.sh" "$1"); . "$D/env"
sp() { (cd "$D/project" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$D/##g" | grep -v '^$' | cut -c1-420 | sed 's/^/    /'; }
vexrow() { v=$(sp vex -g --ecosystems golang --product pkg:generic/app@1 -O - 2>"$D/vex.err"); c=$?
  echo "  vex -g: exit=$c $(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$D/vex.err" | head -8; }
q() { "$@" >/dev/null 2>&1; }
q go install example.com/tool@v1.0.0
(export GOOS=linux GOARCH=arm64; q go install example.com/tool@v1.0.0)
mkdir -p "$D/gobin"; (export GOBIN=$D/gobin; q go install example.com/tool@v1.1.0)
echo "== installed before the patch:"; (cd "$D" && find gopath/bin gobin -type f | sort | short)
echo "== apply -g --offline"; out=$(sp apply -g --offline --ecosystems golang 2>&1); echo "  exit=$?"; printf '%s\n' "$out" | short | head -20
echo "== bin/tool prints: $("$D/gopath/bin/tool")"
vexrow
echo "== the remedy: go install example.com/tool@v1.0.0 (native and arm64)"
sleep 1.1; q go install example.com/tool@v1.0.0; (export GOOS=linux GOARCH=arm64; q go install example.com/tool@v1.0.0)
echo "  bin/tool prints: $("$D/gopath/bin/tool")"
out=$(sp apply -g --offline --ecosystems golang 2>&1); echo "  apply -g again: exit=$?"; printf '%s\n' "$out" | short | head -12
vexrow
echo "== with GOBIN set in the environment (the GOBIN tool is still the unpatched build)"
echo "  gobin/tool prints: $("$D/gobin/tool")"
out=$(export GOBIN=$D/gobin; sp apply -g --offline --ecosystems golang 2>&1); echo "  apply -g: exit=$?"; printf '%s\n' "$out" | short | head -12
(export GOBIN=$D/gobin; vexrow)
echo "== without GOBIN (the tool in the old GOBIN is where no setting points)"
vexrow
