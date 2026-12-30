#!/bin/bash
# cargo_agentrow.sh <work-dir> <cli> <tools/rows> <toolchain>: an agent record over real `hex` 0.4.3 under one
# cargo release (`rustup run <toolchain>`): both profiles built before the patch, `apply --offline`, both
# builds again with no remedy (does the invalidation reach this release's build directory), the check,
# `vex`, `rollback --offline`, both builds. A binary prints `ab` from the upstream crate, `AB` from the patched one.
# A fresh <work-dir> per run and a CARGO_HOME of the row's own; run it outside the repository.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; TC=$4
[ -e "$W/used" ] && { echo "use a fresh work dir"; exit 2; }; touch "$W/used"
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
mkdir -p "$W"/home "$W"/app/src "$W"/after
c() { rustup run "$TC" cargo "$@"; }
sp() { (cd "$W/app" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 PATH="$(dirname "$(rustup which --toolchain "$TC" cargo)"):$PATH" "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-400 | sed 's/^/    /'; }
run() { out=$(sp "$@" 2>&1); echo "  \$ socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -6; }
build() { local flag=$1 dir=$2; (cd "$W/app" && n=$(c build --locked $flag 2>&1 | grep -c 'Compiling hex'); echo "  \$ cargo build $flag   compiled hex: $n   target/$dir/app prints: $("$W/app/target/$dir/app")"); }
vexrow() { v=$(sp vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); k=$?
  echo "  \$ socket-patch vex --offline …   exit=$k   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -3; }
printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/app/Cargo.toml"
printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/app/src/main.rs"
(cd "$W/app" && c generate-lockfile >/dev/null 2>&1) || { echo "cargo generate-lockfile failed"; exit 1; }
echo "== $(c --version | cut -d' ' -f1-2): both profiles built before the patch"
build "" debug; build --release release
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
python3 "$ROWS/nugetout/stage_file.py" "$W/app" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null
run apply --offline
build "" debug; build --release release
run apply --check --offline; vexrow
run rollback --offline --yes
build "" debug; build --release release
run apply --check --offline
