#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh and its scratch_drive test binary)
# rows.sh <new-work-dir> <cli>: what `cargo vet` says about a crate before and after
# socket-patch pins it. Real cargo, smallvec 1.6.0, a CARGO_HOME of its own, the
# supply-chain/ directory `cargo vet init` writes (the crate exempted at 1.6.0).
# Rows: before the scan; agent (`apply --offline` over a staged record); vendored
# (`vendor` through the suites' stand-in service); the control (the user's own path
# `[patch]` of the untouched crate, no socket-patch). The hosted row needs a registry:
# hosted.sh. Needs cargo-vet on PATH (cargo install cargo-vet --locked --root <dir>).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
D=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd)
ROWS=${ROWS:-$HERE/..}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1; unset CARGO_TARGET_DIR
U=eeeeeeee-0000-4000-8000-0000000000d1; PURL=pkg:cargo/smallvec@1.6.0
cd "$D" && cargo new -q app 2>/dev/null && cd app || exit 1
sed -i 's/^edition = .*/&\nlicense = "MIT"\ndescription = "row"/' Cargo.toml
printf 'smallvec = "=1.6.0"\n' >> Cargo.toml
printf 'fn main() {\n    let mut v: smallvec::SmallVec<[u8; 4]> = smallvec::SmallVec::new();\n    v.push(1);\n    println!("len {}", v.len());\n}\n' > src/main.rs
cargo build -q 2>&1 | tail -1
cargo vet init 2>&1 | tail -1
printf '/target\n' > .gitignore
git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
cp -a "$D/app" "$D/base"
gates() { # gates <label> <dir>
  local out rc
  for flags in "" "--locked"; do
    out=$(cd "$2" && cargo vet $flags 2>&1); rc=$?
    printf '  [%s] cargo vet %-9s exit %s  %s\n' "$1" "$flags" "$rc" "$(printf '%s' "$out" | grep -v '^\s*$' | grep -i -E 'Vetting|error|×|smallvec|help' | head -6 | tr '\n' '|' | cut -c1-520)"
  done
}
stage() { # stage <project> <cargo home>: one record that appends a line to smallvec's src/lib.rs
  local src; src=$(ls -d "$2"/registry/src/*/smallvec-1.6.0)
  mkdir -p "$D/after"; { cat "$src/src/lib.rs"; printf '\n// socket-patched stand-in\n'; } > "$D/after/lib.rs"
  python3 "$ROWS/nugetout/stage_file.py" "$1" $U $PURL src/lib.rs "$src/src/lib.rs" "$D/after/lib.rs" >/dev/null
}
echo "== before the scan (smallvec 1.6.0 from crates.io, exempted by cargo vet init)"; gates before "$D/base"
cp -a "$D/base" "$D/agent"; cp -a "$D/home" "$D/home-agent"
( export CARGO_HOME=$D/home-agent; stage "$D/agent" "$D/home-agent"
  "$BIN" apply --offline --cwd "$D/agent" >/dev/null 2>&1; echo "== agent: apply --offline exit $?; Cargo.lock changed: $(cd "$D/agent" && git status --short Cargo.lock | wc -l)"
  gates agent "$D/agent" )
cp -a "$D/base" "$D/ctl"; mkdir "$D/ctl/third_party"; cp -a "$D"/home/registry/src/*/smallvec-1.6.0 "$D/ctl/third_party/smallvec"
rm -f "$D/ctl/third_party/smallvec/.cargo-checksum.json" "$D/ctl/third_party/smallvec/.cargo-ok"
printf '\n[patch.crates-io]\nsmallvec = { path = "third_party/smallvec" }\n' >> "$D/ctl/Cargo.toml"
(cd "$D/ctl" && cargo build -q 2>&1 | tail -1)
echo "== control, no socket-patch: the user's own path [patch] of the untouched smallvec 1.6.0"; gates control "$D/ctl"
if [ -n "${REPO:-}" ]; then
  stage "$D/app" "$D/home"
  out=$(bash "$ROWS/undofail/drive.sh" "$REPO" "$D/app" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/app")
  echo "== vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); $(cd "$D/app" && grep -A1 '^name = "smallvec"' Cargo.lock | tail -1); $(cd "$D/app" && grep -c 'socket' Cargo.toml) [patch] line(s); cargo build --locked --offline: $(cd "$D/app" && cargo build -q --locked --offline >/dev/null 2>&1; echo exit $?)"
  gates vendored "$D/app"
fi
