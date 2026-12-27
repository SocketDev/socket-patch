#!/bin/bash
# rows.sh <cli> <work dir>: a `cargo vendor` project against a vendored scan.
# Real cargo and hex 0.4.3; cargoapi.py offers one patch for the crate (it
# upper-cases the hex table: the app prints AB when patched, ab when not).
BIN=$1; D=$2; HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18472}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
mkdir -p "$D" && cd "$D" && cargo new -q app && cd app || exit 1
printf 'hex = "=0.4.3"\n' >> Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > src/main.rs
cargo build 2>&1 | tail -1
mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config.toml
sed 's/0123456789abcdef/0123456789ABCDEF/' vendor/hex/src/lib.rs > "$D/lib.patched.rs"
python3 "$HERE/cargoapi.py" "$PORT" "$D/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 \
  src/lib.rs vendor/hex/src/lib.rs "$D/lib.patched.rs" & APIPID=$!; sleep 1
app() { cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"; }
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
cp -a "$D/app" "$D/base"
echo "== before"; app
echo "== scan --mode vendored --yes"; sp scan --mode vendored --yes $API; ls -d .socket 2>/dev/null
echo "== apply (the refusal's remedy on main)"; sp apply; app
echo "== get hex --mode vendored --yes"; sp get hex --mode vendored --yes $API
for remedy in "get pkg:cargo/hex@0.4.3 --mode agent --yes" "scan --mode agent --yes"; do
  rm -rf "$D/app" && cp -a "$D/base" "$D/app" && cd "$D/app"
  echo "== control: $remedy"; sp $remedy $API | tail -3; app
done
kill $APIPID
