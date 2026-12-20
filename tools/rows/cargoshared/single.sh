#!/bin/bash
# single.sh <work-dir> <cli>: one Cargo project, no second checkout. Its
# registry copy is already patched when `apply` runs, while target/ holds
# the build from before the patch:
#   cache  - a CI job that restores target/ from a cache saved before the
#            patch (the registry cache was saved after it)
#   global - `apply -g` ran first from another directory, then the project's
#            own `apply`
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
q() { "$@" >/dev/null 2>&1; }
sp() { p=$1; shift; (cd "$W/$p" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-420 | sed 's/^/    /'; }
run() { p=$1; shift; out=$(sp "$p" "$@" 2>&1); echo "  \$ ($p) socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -8; }
build() { (cd "$W/$1" && cargo build --locked 2>&1 | grep -c 'Compiling hex' | sed 's/^/compiled hex: /'; echo "target/debug/app -> $("$W/$1/target/debug/app")") | paste -sd' ' | sed 's/^/  $ cargo build   /'; }
vexrow() { v=$(sp "$1" vex --offline --product pkg:generic/app@1 -O - 2>/dev/null); c=$?
  echo "  \$ ($1) socket-patch vex --offline …   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; }
mk() { rm -rf "$W"/{home,app,elsewhere,after,saved-target}; mkdir -p "$W"/{home,app/src,elsewhere,after}
  printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/app/Cargo.toml"
  printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/app/src/main.rs"
  (cd "$W/app" && q cargo generate-lockfile) || { echo "cargo generate-lockfile failed"; exit 1; }
  build app
  SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
  sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
  for p in app elsewhere; do python3 "$HERE/../nugetout/stage_file.py" "$W/$p" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null; done; }
echo "== cache: target/ restored from a cache saved before the patch"
mk; cp -a "$W/app/target" "$W/saved-target"
run app apply --offline; build app
rm -rf "$W/app/target"; cp -a "$W/saved-target" "$W/app/target"; echo "  (target/ restored from the copy made before the patch)"
run app apply --offline; build app; run app apply --check --offline; vexrow app
echo "== global: apply -g from another directory first"
mk
run elsewhere apply -g --offline --ecosystems cargo
run app apply --offline; build app; run app apply --check --offline; vexrow app
