#!/bin/bash
# revendor_undo.sh <cli> <new work dir>: agent patch of a `cargo vendor` tree, `cargo vendor` again (published bytes back),
# then each undo over a tree that no longer carries the patch: rollback, rollback --preserve-state, remove <purl>.
# After each: diff -r of vendor/ against the tree cargo just wrote, the record, apply --check, the build.
BIN=$1; D=$2; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18493}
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
app() { cargo clean -p hex 2>/dev/null; cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"; }
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
rec() { echo "  [record] manifest patches: $(python3 -c "import json;print(list(json.load(open('.socket/manifest.json')).get('patches',{}).keys()))" 2>&1 | tail -1); blobs: $(ls .socket/blobs 2>/dev/null | wc -l)"; }
echo "== scan --mode agent --yes"; sp scan --mode agent --yes $API | tail -3; rec
echo "== cargo vendor (again)"; cargo vendor 2>&1 | tail -1; cp -r vendor "$D/vendor.fresh"; cp -r .socket "$D/socket.patched"
echo "   tree copy patched lines: $(grep -c 0123456789ABCDEF vendor/hex/src/lib.rs) (1=published)"
for undo in "rollback --yes --offline" "rollback --yes --offline --preserve-state" "remove pkg:cargo/hex@0.4.3 --yes --offline" "rollback --yes --offline --dry-run" "rollback --yes --offline --json"; do
  echo "== $undo"; sp $undo | tail -12
  echo "  [tree] diff -r against the tree cargo wrote: $(diff -r vendor "$D/vendor.fresh" > /dev/null && echo same || echo DIFFERENT)"; diff -rq vendor "$D/vendor.fresh" | head -3
  rec; echo "  -- apply --check:"; sp apply --check --offline | tail -2; app
  # put the patched record back for the next row, and the fresh tree
  cp -r "$D/vendor.fresh/." vendor/ ; mkdir -p .socket; cp -r "$D/socket.patched/." .socket/
done
kill $APIPID
