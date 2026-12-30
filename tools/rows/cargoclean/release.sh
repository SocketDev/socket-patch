#!/bin/bash
# release.sh <work-dir> <cli> <tools/rows> [template|immutable]
# The remedy `cargo_build_cache_stale` prints (`cargo clean -p <crate>`), followed with real
# cargo in a project that builds both profiles. Real `hex` 0.4.3 and a record that swaps its
# lower-case table for an upper-case one: a binary prints `ab` built from the unpatched crate
# and `AB` from the patched one. A CARGO_HOME of the row's own; a fresh <work-dir> per run
# (nothing is deleted). Run outside the repository (its toolchain pin is older).
#   template   `build.build-dir` holds `{workspace-path-hash}`, which socket-patch cannot resolve
#   immutable  the release profile's fingerprint directory cannot be deleted (chattr +i, root)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; KIND=${4:-template}
[ -e "$W/used" ] && { echo "use a fresh work dir"; exit 2; }; touch "$W/used"
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
mkdir -p "$W"/home "$W"/app/src "$W"/app/.cargo "$W"/after
q() { "$@" >/dev/null 2>&1; }
sp() { (cd "$W/app" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-560 | sed 's/^/    /'; }
run() { out=$(sp "$@" 2>&1); echo "  \$ socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -8; }
build() { local flag=$1 dir=$2; (cd "$W/app" && n=$(cargo build --locked $flag 2>&1 | grep -c 'Compiling hex'); echo "  \$ cargo build $flag   compiled hex: $n   target/$dir/app prints: $("$W/app/target/$dir/app")"); }
vexrow() { v=$(sp vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ socket-patch vex --offline …   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -3; }
printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/app/Cargo.toml"
printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/app/src/main.rs"
if [ "$KIND" = template ]; then printf '[build]\nbuild-dir = "{cargo-cache-home}/build/{workspace-path-hash}"\n' > "$W/app/.cargo/config.toml"; fi
(cd "$W/app" && q cargo generate-lockfile) || { echo "cargo generate-lockfile failed"; exit 1; }
echo "== $KIND: both profiles built before the patch ($(cargo --version))"
build "" debug; build --release release
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
cmp -s "$SRC/src/lib.rs" "$W/after/lib.rs" && { echo "the edit changed nothing"; exit 1; }
python3 "$ROWS/nugetout/stage_file.py" "$W/app" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null
if [ "$KIND" = immutable ]; then
  FP=$(find "$W/app/target/release" -type d \( -path '*/.fingerprint/hex-*' -o -path '*/build/hex/*/fingerprint' \) | head -1)
  echo "  chattr +i ${FP#$W/}"; chattr +i "$FP" "$FP"/* || echo "chattr failed"
fi
run apply --offline
echo "-- the remedy as printed"
(cd "$W/app" && out=$(cargo clean -p hex 2>&1); echo "  \$ cargo clean -p hex   exit=$?   $(printf '%s' "$out" | tail -1 | sed 's/^ *//')")
build "" debug; build --release release
run apply --check --offline; vexrow
echo "-- the release profile named"
[ "$KIND" = immutable ] && chattr -R -i "$W/app/target"
(cd "$W/app" && out=$(cargo clean -p hex --release 2>&1); echo "  \$ cargo clean -p hex --release   exit=$?   $(printf '%s' "$out" | tail -1 | sed 's/^ *//')")
build --release release
