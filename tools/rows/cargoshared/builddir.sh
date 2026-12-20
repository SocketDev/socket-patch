#!/bin/bash
# builddir.sh <work-dir> <cli>: one Cargo project whose build directory
# socket-patch cannot resolve (`build.build-dir` with `{workspace-path-hash}`),
# and one whose fingerprint directory cannot be deleted (chattr +i, root).
# `apply` warns `cargo_build_cache_stale`; what do the next build, the check
# and `vex` say?
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
q() { "$@" >/dev/null 2>&1; }
sp() { p=$1; shift; (cd "$W/$p" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-520 | sed 's/^/    /'; }
run() { p=$1; shift; out=$(sp "$p" "$@" 2>&1); echo "  \$ ($p) socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -8; }
build() { (cd "$W/$1" && cargo build --locked 2>&1 | grep -c 'Compiling hex' | sed 's/^/compiled hex: /'; echo "target/debug/app -> $("$W/$1/target/debug/app")") | paste -sd' ' | sed 's/^/  $ cargo build   /'; }
vexrow() { v=$(sp "$1" vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ ($1) socket-patch vex --offline …   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -4; }
mk() { chattr -R -i "$W/app" 2>/dev/null; rm -rf "$W"/{home,app,after}; mkdir -p "$W"/{home,app/src,app/.cargo,after}
  printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/app/Cargo.toml"
  printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/app/src/main.rs"
  printf '%s' "$1" > "$W/app/.cargo/config.toml"
  (cd "$W/app" && q cargo generate-lockfile) || { echo "cargo generate-lockfile failed"; exit 1; }
  build app
  SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
  sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
  python3 "$HERE/../nugetout/stage_file.py" "$W/app" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null; }
echo "== build.build-dir = {cargo-cache-home}/build/{workspace-path-hash}"
mk '[build]
build-dir = "{cargo-cache-home}/build/{workspace-path-hash}"
'
echo "  fingerprints: $(cd "$W" && find home/build app/target -type d -name 'hex-*' -path '*fingerprint*' 2>/dev/null | head -3 | paste -sd' ')"
run app apply --offline; build app; run app apply --check --offline; vexrow app
run app apply --offline; build app
echo "== a fingerprint directory that cannot be deleted (chattr +i)"
mk ''
FP=$(ls -d "$W"/app/target/debug/.fingerprint/hex-*); chattr +i "$FP" "$FP"/* || echo "chattr failed"
run app apply --offline; build app; run app apply --check --offline; vexrow app
chattr -R -i "$W/app"
