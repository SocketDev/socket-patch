#!/bin/bash
# REPO=<repository> DRIVER=<scratch_drive test binary>
# cargopkg.sh <new-work-dir> <cli> [bin|lib]: what `cargo package` makes
# of a crate after a vendored Cargo run. Local only: it never runs
# `cargo publish`, and it deletes nothing (the work directory must not
# exist yet).
# A CARGO_HOME of its own; the crate `acme-tool` depends on `hex = "0.4"`
# locked at 0.4.2 while crates.io has 0.4.3, so a packaged lock that floats
# shows. The record swaps hex's lower-case table for an upper-case one (a
# binary prints `ab` built from upstream, `AB` from the patched copy).
# Prints, before and after `vendor --offline`: the packed file list, the
# hex entry of the packaged Cargo.lock, the `[patch]` of the packaged
# manifest, `cargo package --locked`, and what a build of the unpacked
# .crate with `--locked` prints.
set -u
[ -e "$1" ] && { echo "$1 exists: name a new work directory"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); KIND=${3:-bin}; HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$W/home" "$W/tool/src" "$W/after"; N=0
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTFLAGS
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CARGO_TERM_COLOR=never
P=$W/tool
printf '[package]\nname = "acme-tool"\nversion = "1.0.0"\nedition = "2021"\ndescription = "row"\nlicense = "MIT"\n\n[dependencies]\nhex = "0.4"\n' > "$P/Cargo.toml"
if [ "$KIND" = lib ]; then printf 'pub fn f() -> String { hex::encode([0xabu8]) }\n' > "$P/src/lib.rs"
else printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$P/src/main.rs"; fi
printf '/target\n' > "$P/.gitignore"
q() { "$@" >/dev/null 2>&1; }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-300 | sed 's/^/    /'; }
(cd "$P" && q cargo generate-lockfile && q cargo update -p hex --precise 0.4.2 && q cargo fetch --locked) || { echo "cargo setup failed"; exit 1; }
git -C "$P" init -q; git -C "$P" add -A; git -C "$P" -c user.name=row -c user.email=row@example.com commit -qm base
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.2)
sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
cmp -s "$SRC/src/lib.rs" "$W/after/lib.rs" && { echo "the edit changed nothing"; exit 1; }
rows() {
  echo "  locked hex in the checkout: $(grep -A1 '^name = "hex"' "$P/Cargo.lock" | tail -1)"
  if [ "$KIND" = bin ]; then echo "  \$ cargo run --locked            -> $(cd "$P" && cargo run --locked -q 2>&1 | tail -1 | cut -c1-200)"; fi
  echo "  \$ cargo package --list          ($(cd "$P" && cargo package --list 2>/dev/null | wc -l) files)"; (cd "$P" && cargo package --list 2>&1) | short
  out=$(cd "$P" && cargo package --no-verify 2>&1); echo "  \$ cargo package --no-verify      exit=$?"; printf '%s\n' "$out" | short | tail -6
  N=$((N+1)); mkdir -p "$W/unpack$N"; tar xzf "$P/target/package/acme-tool-1.0.0.crate" -C "$W/unpack$N" 2>/dev/null
  U=$W/unpack$N/acme-tool-1.0.0
  if [ -f "$U/Cargo.lock" ]; then echo "  the packaged Cargo.lock's hex: $(grep -A3 '^name = "hex"' "$U/Cargo.lock" | tail -3 | tr '\n' ' ')"; else echo "  the .crate holds no Cargo.lock"; fi
  echo "  [patch] in the packaged Cargo.toml: $(grep -c '^\[patch' "$U/Cargo.toml" 2>/dev/null)    in Cargo.toml.orig: $(grep -c '^\[patch' "$U/Cargo.toml.orig" 2>/dev/null)"
  if [ "$KIND" = bin ] && [ -f "$U/Cargo.lock" ]; then echo "  \$ cargo run --locked (the unpacked .crate) -> $(cd "$U" && cargo run --locked -q 2>&1 | tail -1 | cut -c1-200)"; fi
  out=$(cd "$P" && cargo package --no-verify -v 2>&1); printf '%s\n' "$out" | grep -i 'note\|warning' | short | head -5
  out=$(cd "$P" && cargo package --locked 2>&1); echo "  \$ cargo package --locked         exit=$?"; printf '%s\n' "$out" | short | tail -5
}
echo "== before the run ($KIND)"; rows
python3 "$HERE/../nugetout/stage_file.py" "$P" eeeeeeee-0000-4000-8000-00000000000c pkg:cargo/hex@0.4.2 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null
# `vendor` takes its artifact from the patch service: the suites' stand-in
# packs the registry copy of the record (REPO=<repository>, DRIVER=<the
# scratch_drive test binary>, entry 12-12 19Z).
out=$(cd "${REPO:?the repository, for the scratch driver}/crates/socket-patch-cli" && SCRATCH_PROJ="$P" SCRATCH_ARGS="vendor|--offline|--cwd|$P" SCRATCH_ENV="CARGO_HOME=$CARGO_HOME" \
  "${DRIVER:?the scratch_drive test binary}" --ignored --exact scratch_run --nocapture 2>&1 | sed -n '/^SCRATCH exit/,/^test scratch_run/p')
echo "== \$ socket-patch vendor (the stand-in service)   exit=$(printf '%s\n' "$out" | sed -n 's/^SCRATCH exit=//p')"; printf '%s\n' "$out" | grep -v '^SCRATCH exit\|^--std\|^test scratch_run' | short | head -24
git -C "$P" add -A; git -C "$P" -c user.name=row -c user.email=row@example.com commit -qm vendored
echo "  committed: $(git -C "$P" show --stat --format= HEAD | tail -1)"
echo "== after the run ($KIND)"; rows
