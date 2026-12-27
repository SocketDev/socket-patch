#!/bin/bash
# gorow.sh <cli> <mk dir with vend0> <label> <args...>: an undo of a vendored Go
# package whose artifact directory cannot be deleted (one file immutable).
BIN=$1; D=$2; label=$3; shift 3
. "$D/env"
U=4d5e6f70-8192-4a1b-8c2d-0123456789ab
W=$D/row-$label; chattr -R -i "$W" 2>/dev/null; rm -rf "$W"; cp -a "$D/vend0" "$W"
F=$W/.socket/vendor/golang/$U/example.com/upstream@v1.0.0/lib.go
sp() { (cd "$W" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$W" 2>&1); }
state() { echo "   left: $(cd "$W" && find .socket/vendor -type f 2>/dev/null | wc -l) files under .socket/vendor; ledger entries: $(python3 -c "import json,sys
try: print(len(json.load(open(sys.argv[1]))['entries']))
except Exception as e: print('no ledger')" "$W/.socket/vendor/state.json"); manifest records: $(python3 -c "import json,sys
try: print(len(json.load(open(sys.argv[1]))['patches']))
except Exception: print('no manifest')" "$W/.socket/manifest.json"); go.mod replace lines: $(grep -c '^replace' "$W/go.mod"); go run: $(cd "$W" && go run ./cmd/app 2>&1 | tail -1 | cut -c1-160)"; }
echo "== [$label] $*   (lib.go of the vendored copy immutable)"
chattr +i "$F" || { echo "chattr failed"; exit 1; }
out=$(sp "$@"); echo "   exit $?"; printf '%s\n' "$out" | sed "s#$W#<proj>#g" | cut -c1-600 | sed 's/^/   | /' | head -40
state
out=$(sp vendor --check); echo "   vendor --check: exit $?: $(printf '%s' "$out" | tr '\n' ' ' | sed "s#$W#<proj>#g" | cut -c1-400)"
chattr -i "$F" 2>/dev/null
echo "   -- flag cleared, the same command again"
out=$(sp "$@"); echo "   exit $?"; printf '%s\n' "$out" | sed "s#$W#<proj>#g" | cut -c1-400 | sed 's/^/   | /' | head -12
state
(cd "$W" && git status --short | sed 's/^/   git: /' | head -8)
