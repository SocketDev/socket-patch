#!/bin/bash
# vendorshapes.sh <cli> <new work dir>: `cargo vendor` tree shapes against agent mode and its undo.
# Row A: two releases of one crate (hex 0.4.3 and, through a renamed dependency, hex 0.3.2): cargo names the
#        directories `hex` and `hex-0.3.2`. The patch is for 0.3.2 only.
# Row B: `cargo vendor --versioned-dirs` (`hex-0.4.3/`). The patch is for 0.4.3.
# Each row: scan --mode agent, the build, apply --check, rollback, then `diff -r` of the tree against a copy
# made before the patch (the committed tree must come back byte for byte). Real cargo; ../cargovendor/cargoapi.py.
BIN=$1; D=$2; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18484}
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
row() { # <name> <purl> <vendor dir of the crate> <table file rel> <vendor flags>
  local N=$1 R=$D/$1 PURL=$2 VD=$3 F=$4; shift 4
  mkdir -p $R && cd $R && export CARGO_HOME=$R/home && cargo new -q --vcs none app && cd app || return 1
  printf 'hex = "=0.4.3"\nhexold = { package = "hex", version = "=0.3.2" }\n' >> Cargo.toml
  echo 'fn main() { println!("{} {}", hex::encode([0xab]), hexold::encode([0xab])); }' > src/main.rs
  cargo build 2>&1 | tail -1
  mkdir -p .cargo && cargo vendor "$@" 2>/dev/null > .cargo/config.toml; ls vendor | tr '\n' ' '; echo
  sed 's/0123456789abcdef/0123456789ABCDEF/' vendor/$VD/$F > $R/patched.rs
  cmp -s vendor/$VD/$F $R/patched.rs && { echo "  the stand-in patch changes nothing in $VD/$F"; return 1; }
  python3 "$TOOLS/cargovendor/cargoapi.py" "$PORT" "$R/api.log" $PURL 33333333-3333-4333-8333-333333333333 $F vendor/$VD/$F $R/patched.rs & local APIPID=$!; sleep 1
  cp -a $R/app $R/before
  echo "== [$N] before"; cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"
  echo "== [$N] scan --mode agent --yes"; sp scan --mode agent --yes $API | tail -4
  echo "  changed in vendor/: $(diff -rq $R/before/vendor $R/app/vendor | sed "s|$R/||g" | tr '\n' ';')"
  cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"
  echo "== [$N] apply --check"; sp apply --check --offline | tail -2
  echo "== [$N] rollback --yes"; sp rollback --yes --offline | tail -3
  echo "  vendor/ against the copy made before the patch: $(diff -r $R/before/vendor $R/app/vendor >/dev/null && echo identical || diff -rq $R/before/vendor $R/app/vendor | sed "s|$R/||g" | tr '\n' ';')"
  echo "  the checksum file: $(wc -c < $R/before/vendor/$VD/.cargo-checksum.json) bytes and $(wc -l < $R/before/vendor/$VD/.cargo-checksum.json) newlines before, $(wc -c < $R/app/vendor/$VD/.cargo-checksum.json) and $(wc -l < $R/app/vendor/$VD/.cargo-checksum.json) after; the same JSON value: $(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))==json.load(open(sys.argv[2])))" $R/before/vendor/$VD/.cargo-checksum.json $R/app/vendor/$VD/.cargo-checksum.json)"
  echo "  .cargo/, Cargo.lock, Cargo.toml: $(diff -r $R/before/.cargo $R/app/.cargo >/dev/null && cmp -s $R/before/Cargo.lock $R/app/Cargo.lock && cmp -s $R/before/Cargo.toml $R/app/Cargo.toml && echo identical || echo DIFFER)"
  cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"
  kill $APIPID; sleep 0.3
}
row two-releases pkg:cargo/hex@0.3.2 hex-0.3.2 src/lib.rs
row versioned-dirs pkg:cargo/hex@0.4.3 hex-0.4.3 src/lib.rs --versioned-dirs
