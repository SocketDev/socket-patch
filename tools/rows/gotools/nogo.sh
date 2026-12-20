#!/bin/bash
# nogo.sh <work-dir> <cli>: the installed-tool check of a global Go apply
# with `go` off PATH for socket-patch (a later CI step, an image without
# the toolchain, a shell whose PATH lacks it). The tool is installed before
# the patch with the real `go`; `apply -g` and `vex -g` then run with a PATH
# that has no `go`, and again with it.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); BIN=$2
D=$("$HERE/mk.sh" "$1"); . "$D/env"
GODIR=$(dirname "$(command -v go)")
NOGO=$(printf '%s' "$PATH" | tr ':' '\n' | while read -r d; do [ -x "$d/go" ] || printf '%s:' "$d"; done); NOGO=${NOGO%:}
sp() { (cd "$D/project" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$D/##g" | grep -v '^$' | cut -c1-520 | sed 's/^/    /'; }
vexrow() { v=$(sp vex -g --ecosystems golang --product pkg:generic/app@1 -O - 2>"$D/vex.err"); c=$?
  echo "  vex -g: exit=$c $(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$D/vex.err" | head -8; }
q() { "$@" >/dev/null 2>&1; }
q go install example.com/tool@v1.0.0
echo "== installed before the patch: bin/tool prints: $("$D/gopath/bin/tool")   (go was found in $GODIR)"
echo "== go off PATH: apply -g --offline"
out=$(PATH=$NOGO sp apply -g --offline --ecosystems golang 2>&1); echo "  exit=$?"; printf '%s\n' "$out" | short | head -20
echo "  apply -g --json (again), warnings: $(PATH=$NOGO sp apply -g --offline --ecosystems golang --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("status"), [w["code"] for w in d.get("warnings",[])])')"
echo "== bin/tool prints: $("$D/gopath/bin/tool")"
echo "== go off PATH:"; (PATH=$NOGO; vexrow)
echo "  vex -g --json, warnings: $(PATH=$NOGO sp vex -g --ecosystems golang --product pkg:generic/app@1 -O "$D/v.json" --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("status"), [w["code"] for w in d.get("warnings",[])])')"
echo "== go on PATH:"; vexrow
