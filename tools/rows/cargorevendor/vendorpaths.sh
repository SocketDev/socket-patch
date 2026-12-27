#!/bin/bash
# vendorpaths.sh <cli> <new work dir> <shape>: a `cargo vendor` tree named by a config the 12-27 21Z rows only read.
#   shape: third_party  the tree at `third_party/`, the project's .cargo/config.toml
#          home         the tree at an absolute path, named by $CARGO_HOME/config.toml alone
#          legacy       the tree at `vendor/`, named by the legacy `.cargo/config`
#          both         `.cargo/config` (vendor/) beside `.cargo/config.toml` (no replacement): cargo reads the legacy one
# Real cargo and hex 0.4.3; ../cargovendor/cargoapi.py. Then the build, apply --check, vex, rollback, the build.
BIN=$1; D=$2; SHAPE=$3; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18491}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
mkdir -p "$D" && cd "$D" && cargo new -q --vcs none app && cd app || exit 1
printf 'hex = "=0.4.3"\n' >> Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > src/main.rs
cargo build 2>&1 | tail -1
case $SHAPE in
  third_party) V=third_party; mkdir -p .cargo && cargo vendor third_party 2>/dev/null > .cargo/config.toml ;;
  home)        V=$D/tree; cargo vendor "$V" 2>/dev/null > "$D/printed.toml"; cp "$D/printed.toml" "$CARGO_HOME/config.toml" ;;
  legacy)      V=vendor; mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config ;;
  both)        V=vendor; mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config; printf '[build]\njobs = 2\n' > .cargo/config.toml ;;
esac
echo "-- the config cargo printed:"; cat .cargo/config.toml .cargo/config "$D/printed.toml" 2>/dev/null | grep -v '^$' | sed 's/^/   /'
sed 's/0123456789abcdef/0123456789ABCDEF/' "$V/hex/src/lib.rs" > "$D/lib.patched.rs"
python3 "$TOOLS/cargovendor/cargoapi.py" "$PORT" "$D/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 \
  src/lib.rs "$V/hex/src/lib.rs" "$D/lib.patched.rs" & APIPID=$!; sleep 1
app() { cargo build --offline --locked 2>&1 | grep -v '^warning: .*config. is deprecated\|^warning: both\|^$' | tail -1; echo "  app prints $(./target/debug/app)"; }
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
st() { echo "  [state] tree copy: $(grep -c 0123456789ABCDEF "$V/hex/src/lib.rs") (2=patched); registry copy: $(cat $CARGO_HOME/registry/src/*/hex-0.4.3/src/lib.rs 2>/dev/null | grep -c 0123456789ABCDEF) (2=patched)"; }
echo "== before"; app; st
echo "== cargo's own answer: $(cargo metadata --offline --format-version 1 2>/dev/null | python3 -c "import json,sys; print([p['manifest_path'] for p in json.load(sys.stdin)['packages'] if p['name']=='hex'])")"
echo "== scan --mode agent --yes"; sp scan --mode agent --yes $API | tail -8; app; st
echo "== apply --check"; sp apply --check --offline | tail -4
echo "== vex"; sp vex --offline --output "$D/vex1.json" | tail -5; python3 - "$D/vex1.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1])); print("  statements:", [(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])
except Exception as e: print("  no document:", e)
PY
echo "== rollback --yes --offline"; sp rollback --yes --offline | tail -6; app; st
echo "== apply --check after the undo"; sp apply --check --offline | tail -3
kill $APIPID
