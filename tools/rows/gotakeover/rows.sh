#!/bin/bash
# rows.sh <cli> <repo> <work dir> [port]: a Go module patched in agent mode
# (a `.socket/go-patches/` redirect), taken over by a vendored run, undone,
# and then the command the undo's warning names.
#
# Needs ../gotools/mk.sh, ../cargovendor/cargoapi.py, ../undofail/drive.sh and
# the scratch driver with `scratch_any` (scratch_any.rs appended to
# ../undofail/scratch_drive.rs in <repo>/crates/socket-patch-cli/tests/, built
# with `cargo test -p socket-patch-cli --test scratch_drive --no-run`).
BIN=$1; R=$2; D=$3; PORT=${4:-18931}; HERE=$(cd "$(dirname "$0")" && pwd)
bash "$HERE/../gotools/mk.sh" "$D" >/dev/null; D=$(cd "$D" && pwd); . "$D/env"
PURL=pkg:golang/example.com/upstream@v1.0.0; UUID=4d5e6f70-8192-4a1b-8c2d-0123456789ab
mkdir -p "$D/repo/cmd/app"; cd "$D/repo"
printf 'module example.com/app\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/upstream"\n)\n\nfunc main() { fmt.Println(upstream.Greeting()) }\n' > cmd/app/main.go
go mod download 2>&1 | tail -1; go mod tidy 2>&1 | tail -1
cp -r "$D/project/.socket" "$D/repo/"
printf 'package upstream\n\nfunc Greeting() string { return "PRISTINE" }\n' > "$D/before.go"
printf 'package upstream\n\nfunc Greeting() string { return "PATCHED" }\n' > "$D/after.go"
python3 "$HERE/../cargovendor/cargoapi.py" "$PORT" "$D/api.log" "$PURL" "$UUID" lib.go "$D/before.go" "$D/after.go" & APIPID=$!
trap 'kill $APIPID 2>/dev/null' EXIT; sleep 1
APIA="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
API="--api-url|http://127.0.0.1:$PORT|--api-token|tok|--org|o"
GOENV="GOMODCACHE=$D/gopath/pkg/mod|GOPATH=$D/gopath|GOFLAGS=-mod=mod|GOPROXY=file://$D/proxy|GOSUMDB=off|GOCACHE=$D/gocache"
any() { local W=$1; DRV=$(ls -t "$R"/target/debug/deps/scratch_drive-* | grep -v '\.d$' | head -1)
  (cd "$R/crates/socket-patch-cli" && SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SCRATCH_PROJ="$W" SCRATCH_ENV="$GOENV" SCRATCH_ARGS="$2" \
    CARGO_MANIFEST_DIR="$R/crates/socket-patch-cli" "$DRV" --ignored --exact scratch_any --nocapture 2>&1 | sed -n '/^SCRATCH exit/,/^test scratch_any/p' | grep -v '^test scratch_any'); }
sp() { (cd "$W" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$W" 2>&1); }
count() { python3 -c "import json,sys
try: print(len(json.load(open(sys.argv[1]))[sys.argv[2]]))
except Exception: print('none')" "$1" "$2"; }
state() { echo "   -> manifest records: $(count "$W/.socket/manifest.json" patches); ledger entries: $(count "$W/.socket/vendor/state.json" entries); replace: $(grep '^replace' "$W/go.mod" | sed 's/.*=> //' | tr '\n' ' '); app prints: $(cd "$W" && go run ./cmd/app 2>&1 | tail -1 | cut -c1-120)"; }
show() { sed "s#$W#<proj>#g" | grep -v 'api-token\|Got: tok' | cut -c1-260 | sed 's/^/   | /'; }
named() { grep 'was not restored' | awk -F'`' '{for(i=2;i<=NF;i+=2) if ($i ~ /^socket-patch /) {print $i; exit}}'; }

W=$D/repo; echo "== agent mode: apply --offline"; sp apply --offline | show; state; cp -a "$D/repo" "$D/agent0"

echo "== control: the standalone vendor (manifest-driven) takes the redirect over"
W=$D/ctl; cp -a "$D/agent0" "$W"
bash "$HERE/../undofail/drive.sh" "$R" "$W" "$GOENV" "vendor|--cwd|$W" | grep -i 'exit\|took over\|moved' | show; state
out=$(sp vendor --revert); echo "$out" | show; state
cmd=$(echo "$out" | named); echo "   the named command: $cmd"; sp ${cmd#socket-patch } | tail -2 | show; state

for take in "scan|--mode|vendored|--yes" "get|$PURL|--mode|vendored|--yes"; do
  for undo in "vendor --revert" "rollback --yes --offline" "remove $PURL --yes --offline"; do
    echo "== $(echo "$take" | tr '|' ' ') takes the redirect over; then $undo"
    W=$D/row; rm -rf "$W"; cp -a "$D/agent0" "$W"
    any "$W" "$take|--cwd|$W|$API" | grep -i 'exit\|took over\|moved' | show; state
    out=$(sp $undo); echo "   exit $?"; echo "$out" | grep -i 'warning\|reverted' | show; state
    cmd=$(echo "$out" | named); echo "   the named command: $cmd"
    out=$(sp ${cmd#socket-patch } --yes $APIA); echo "   exit $?"; echo "$out" | tail -2 | show; state
  done
done

echo "== control: after the undo, the agent-mode commands"
W=$D/rev; cp -a "$D/agent0" "$W"; any "$W" "scan|--mode|vendored|--yes|--cwd|$W|$API" >/dev/null; sp vendor --revert >/dev/null
for c in "get $PURL --mode agent --yes" "scan --mode agent --yes"; do
  W=$D/row; rm -rf "$W"; cp -a "$D/rev" "$W"; echo "-- $c"; sp $c $APIA | grep -i 'applied' | show; state
done
