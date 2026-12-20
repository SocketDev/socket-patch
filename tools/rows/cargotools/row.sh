#!/bin/bash
# row.sh <work-dir> <cli>: a tool installed with `cargo install` before a
# global Cargo apply (the Cargo twin of `go_installed_tool_stale`, #422).
# A CARGO_HOME of its own; the tool prints hex::encode([0xab]) with real
# hex 0.4.3 from crates.io; the record swaps hex's lower-case table for an
# upper-case one (`ab` -> `AB`), so what a binary prints says which source
# it was built from. Prints `apply -g`, the tool, `apply --check -g`,
# `vex -g`, then a reinstall and `vex -g` again.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$W"/{home,tool,project,after}; mkdir -p "$W"/{home,tool/src,project,after}
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTFLAGS
printf '[package]\nname = "tool"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/tool/Cargo.toml"
printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/tool/src/main.rs"
q() { "$@" >/dev/null 2>&1; }
(cd "$W/tool" && q cargo generate-lockfile && q cargo install --path . --locked) || { echo "cargo install failed"; exit 1; }
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
cmp -s "$SRC/src/lib.rs" "$W/after/lib.rs" && { echo "the edit changed nothing"; exit 1; }
python3 "$HERE/../nugetout/stage_file.py" "$W/project" eeeeeeee-0000-4000-8000-00000000000c pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null
sp() { (cd "$W/project" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-420 | sed 's/^/    /'; }
tool() { echo "  \$ home/bin/tool   -> $("$CARGO_HOME/bin/tool")   (the registry source: $(grep -c '^const HEX_CHARS_LOWER: &\[u8; 16\] = b"0123456789abcdef"' "$SRC/src/lib.rs" | sed 's/1/unpatched/;s/0/patched/'))"; }
vexrow() { v=$(sp vex -g --offline --ecosystems cargo --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ socket-patch vex -g --ecosystems cargo …   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -6; }
echo "== installed before the patch"; tool
out=$(sp apply -g --offline --ecosystems cargo 2>&1); echo "  \$ socket-patch apply -g --offline --ecosystems cargo   exit=$?"; printf '%s\n' "$out" | short | head -10
tool
echo "  apply -g --json (a second run): $(sp apply -g --offline --ecosystems cargo --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print("status", d.get("status"), "warnings", [w["code"] for w in d.get("warnings",[])])')"
out=$(sp apply --check -g --offline --ecosystems cargo 2>&1); echo "  \$ socket-patch apply --check -g …   exit=$?"; printf '%s\n' "$out" | short | head -4
vexrow
echo "== cargo install --path . --locked --force (the tool's own target/ is reused)"
(cd "$W/tool" && q cargo install --path . --locked --force); tool
echo "== cargo install --path . --locked --force --target-dir <a new directory>"
(cd "$W/tool" && q cargo install --path . --locked --force --target-dir "$W/fresh-target"); tool; vexrow
