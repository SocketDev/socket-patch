#!/bin/bash
# revendor.sh <cli> <new work dir>: a `cargo vendor` project patched in agent mode, then `cargo vendor` run again
# (the step that rewrites vendor/), then apply --check, vex, apply. Real cargo and hex 0.4.3; ../cargovendor/cargoapi.py.
BIN=$1; D=$2; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18481}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
mkdir -p "$D" && cd "$D" && cargo new -q --vcs none app && cd app || exit 1
printf 'hex = "=0.4.3"\n' >> Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > src/main.rs
cargo build 2>&1 | tail -1
mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config.toml
sed 's/0123456789abcdef/0123456789ABCDEF/' vendor/hex/src/lib.rs > "$D/lib.patched.rs"
python3 "$TOOLS/cargovendor/cargoapi.py" "$PORT" "$D/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 \
  src/lib.rs vendor/hex/src/lib.rs "$D/lib.patched.rs" & APIPID=$!; sleep 1
app() { cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"; }
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
st() { echo "  [state] vendor copy: $(grep -c 0123456789ABCDEF vendor/hex/src/lib.rs) (2=patched); registry copy: $(grep -c 0123456789ABCDEF $CARGO_HOME/registry/src/*/hex-0.4.3/src/lib.rs 2>/dev/null) (2=patched); checksum row: $(python3 -c "import json;print(json.load(open('vendor/hex/.cargo-checksum.json'))['files']['src/lib.rs'][:12])")"; }
echo "== before"; app; st
echo "== scan --mode agent --yes"; sp scan --mode agent --yes $API | tail -8; app; st
echo "== apply --check"; sp apply --check --offline | tail -4
echo "== vex"; sp vex --offline --output "$D/vex1.json" | tail -5; python3 - "$D/vex1.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1])); print("  statements:", [(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])
except Exception as e: print("  no document:", e)
PY
echo "== cargo vendor (again)"; cargo vendor 2>&1 | tail -3 ; echo "  exit $?"; st; app
echo "== apply --check"; sp apply --check --offline | tail -6
echo "== vex"; sp vex --offline --output "$D/vex2.json" | tail -6; python3 - "$D/vex2.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1])); print("  statements:", [(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])
except Exception as e: print("  no document:", e)
PY
echo "== apply"; sp apply --offline | tail -6; app; st
echo "== apply --check"; sp apply --check --offline | tail -3
kill $APIPID
