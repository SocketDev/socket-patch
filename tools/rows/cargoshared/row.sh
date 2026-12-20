#!/bin/bash
# row.sh <work-dir> <cli>: two checkouts of one Cargo project (A and B, as two
# git worktrees or two clones are) sharing one CARGO_HOME, each with the same
# agent record in its own .socket/. Both are built before the patch. The app
# prints hex::encode([0xab]) with real hex 0.4.3; the record swaps hex's
# lower-case table for an upper-case one, so `ab` / `AB` says which source the
# binary was built from. A applies first; B's apply then finds the shared
# registry copy patched.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$W"/{home,A,B,after}; mkdir -p "$W"/{home,A/src,after}
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/A/Cargo.toml"
printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/A/src/main.rs"
q() { "$@" >/dev/null 2>&1; }
(cd "$W/A" && q cargo generate-lockfile) || { echo "cargo generate-lockfile failed"; exit 1; }
cp -r "$W/A" "$W/B"
build() { (cd "$W/$1" && cargo build --locked 2>&1 | grep -c 'Compiling hex' | sed 's/^/compiled hex: /'; echo "$1/target/debug/app -> $("$W/$1/target/debug/app")") | paste -sd' ' | sed 's/^/  $ cargo build   /'; }
echo "== both checkouts built before the patch"; build A; build B
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
cmp -s "$SRC/src/lib.rs" "$W/after/lib.rs" && { echo "the edit changed nothing"; exit 1; }
for p in A B; do python3 "$HERE/../nugetout/stage_file.py" "$W/$p" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null; done
sp() { p=$1; shift; (cd "$W/$p" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-420 | sed 's/^/    /'; }
vexrow() { v=$(sp "$1" vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ ($1) socket-patch vex --offline …   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -6; }
run() { p=$1; shift; out=$(sp "$p" "$@" 2>&1); echo "  \$ ($p) socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -8; }
for p in A B; do
  echo "== $p: apply, build, check, vex"
  run $p apply --offline
  echo "  apply --json (again): $(sp $p apply --offline --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print("status", d.get("status"), "summary", {k:v for k,v in d.get("summary",{}).items() if v}, "warnings", [w["code"] for w in d.get("warnings",[])])')"
  build $p
  run $p apply --check --offline
  vexrow $p
done
echo "== B: the remedy a person would try"
(cd "$W/B" && q cargo clean -p hex); build B
if [ "${UNDO:-0}" = 1 ]; then
  for p in A B; do echo "== $p: rollback, build"; run $p rollback --offline; build $p; done
fi
