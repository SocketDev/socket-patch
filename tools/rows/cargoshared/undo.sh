#!/bin/bash
# undo.sh <work-dir> <cli>: each undo of an agent-mode Cargo patch over a
# project built with the patch: does the next build link the original crate?
#   rollback, remove <purl>, rollback <purl>, remove --skip-rollback (control: keeps the patch)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
q() { "$@" >/dev/null 2>&1; }
sp() { (cd "$W/app" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-420 | sed 's/^/    /'; }
run() { out=$(sp "$@" 2>&1); echo "  \$ socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -7; }
build() { (cd "$W/app" && cargo build --locked 2>&1 | grep -c 'Compiling hex' | sed 's/^/compiled hex: /'; echo "target/debug/app -> $("$W/app/target/debug/app")") | paste -sd' ' | sed 's/^/  $ cargo build   /'; }
mk() { rm -rf "$W"/{home,app,after}; mkdir -p "$W"/{home,app/src,after}
  printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/app/Cargo.toml"
  printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/app/src/main.rs"
  (cd "$W/app" && q cargo generate-lockfile && q cargo build --locked) || { echo "cargo failed"; exit 1; }
  SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
  sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
  python3 "$HERE/../nugetout/stage_file.py" "$W/app" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null
  q sp apply --offline; build; }
for undo in "rollback --offline" "remove --offline pkg:cargo/hex@0.4.3" "rollback --offline pkg:cargo/hex@0.4.3" "remove --offline --skip-rollback pkg:cargo/hex@0.4.3"; do
  echo "== $undo"; mk; run $undo; build
done
