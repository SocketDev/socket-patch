#!/bin/bash
# cargorow.sh <cli> <work dir>: vex over a vendored Cargo crate while the
# registry's own copy sits in CARGO_HOME/registry/src.
# Before: a project <dir>/app with `hex = "=0.4.3"` and CARGO_HOME=<dir>/home,
# built once; ../nugetout/stage_file.py <dir>/app <uuid> pkg:cargo/hex@0.4.3
# src/lib.rs <registry copy> <patched copy>; ../undofail/drive.sh <repo>
# <dir>/app "CARGO_HOME=<dir>/home" "vendor|--json|--cwd|<dir>/app".
BIN=$1; D=$2
export CARGO_HOME=$D/home; unset CARGO_TARGET_DIR; cd "$D/app" || exit 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$D/app" 2>&1; }
vexrow() {
  rm -f "$D/vex.json"; out=$(sp vex --json --offline --product pkg:generic/x@1 -O "$D/vex.json")
  echo "  [$1] vex exit $?: statements=$(python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$D/vex.json" 2>/dev/null) warnings=$(printf '%s' "$out" | python3 -c "import json,sys; d=json.load(sys.stdin); print([(w['code'], w['detail'][:230]) for w in d.get('warnings',[])])")"
}
vexrow "after vendor, before a build"
cargo build 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"
vexrow "after cargo build"
cargo fetch 2>&1 | tail -1; cargo build --locked 2>&1 | tail -1
vexrow "after cargo fetch and build --locked"
mv "$D/home/registry/src" "$D/home/registry/src.parked"
vexrow "registry src parked"
cargo build 2>&1 | tail -1
echo "  app prints $(./target/debug/app); registry/src back: $(ls "$D/home/registry/src" 2>/dev/null | wc -l) dir(s)"
vexrow "after that build"
mv "$D/home/registry/src.parked" "$D/home/registry/src" 2>/dev/null
sp vendor --check | head -3
