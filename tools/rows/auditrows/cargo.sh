#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh and its scratch_drive test binary)
# cargo.sh <new-work-dir> <cli>: what `cargo audit` and `cargo deny check` say about a crate before
# and after socket-patch pins it. Real cargo, smallvec 1.6.0 (RUSTSEC-2021-0003), a CARGO_HOME of
# its own, the `deny.toml` that `cargo deny init` writes with MIT and Apache-2.0 allowed.
# Rows: before the scan; agent (`apply --offline` over a staged record); vendored (`vendor` through
# the suites' stand-in service); the control (the user's own path `[patch]` of the untouched crate,
# no socket-patch). The hosted row needs a registry: hold.patch and the README.
# Needs cargo-audit and cargo-deny on PATH (cargo install --locked --root <dir>), the advisory
# database (github.com/rustsec/advisory-db) and crates.io.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
D=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1; unset CARGO_TARGET_DIR
U=eeeeeeee-0000-4000-8000-0000000000d1; PURL=pkg:cargo/smallvec@1.6.0
cd "$D" && cargo new -q app 2>/dev/null && cd app || exit 1
sed -i 's/^edition = .*/&\nlicense = "MIT"\ndescription = "row"/' Cargo.toml
printf 'smallvec = "=1.6.0"\n' >> Cargo.toml
printf 'fn main() {\n    let mut v: smallvec::SmallVec<[u8; 4]> = smallvec::SmallVec::new();\n    v.push(1);\n    println!("len {}", v.len());\n}\n' > src/main.rs
cargo build -q 2>&1 | tail -1
cargo deny init >/dev/null 2>&1
python3 - <<'EOF'
import re
t = open('deny.toml').read()
t = re.sub(r'(\[licenses\][\s\S]*?allow = \[)[\s\S]*?\]', r'\1\n    "MIT",\n    "Apache-2.0",\n]', t, count=1)
open('deny.toml', 'w').write(t)
EOF
printf '/target\n' > .gitignore
git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
cp -a "$D/app" "$D/base"
gates() { # gates <label> <dir>
  local out rc
  out=$(cd "$2" && cargo audit --color never 2>&1); rc=$?
  echo "  [$1] cargo audit                   exit $rc  $(printf '%s' "$out" | grep -c 'RUSTSEC-2021-0003') line(s) name RUSTSEC-2021-0003; $(printf '%s' "$out" | tail -1 | cut -c1-80)"
  for c in advisories sources bans licenses; do
    out=$(cd "$2" && cargo deny --color never check $c 2>&1); rc=$?
    echo "  [$1] cargo deny check $c $(printf '%*s' $((11 - ${#c})) '') exit $rc  $(printf '%s' "$out" | tail -1)"
  done
}
stage() { # stage <project> <cargo home>: one record that appends a line to smallvec's src/lib.rs
  local src; src=$(ls -d "$2"/registry/src/*/smallvec-1.6.0)
  mkdir -p "$D/after"; { cat "$src/src/lib.rs"; printf '\n// socket-patched stand-in\n'; } > "$D/after/lib.rs"
  python3 "$HERE/../nugetout/stage_file.py" "$1" $U $PURL src/lib.rs "$src/src/lib.rs" "$D/after/lib.rs" >/dev/null
}
echo "== before the scan (smallvec 1.6.0 from crates.io)"; gates before "$D/base"
# agent: a cargo home of its own, since apply edits the registry copy in place
cp -a "$D/base" "$D/agent"; cp -a "$D/home" "$D/home-agent"
( export CARGO_HOME=$D/home-agent; stage "$D/agent" "$D/home-agent"
  "$BIN" apply --offline --cwd "$D/agent" >/dev/null 2>&1; echo "== agent: apply --offline exit $?; Cargo.lock changed: $(cd "$D/agent" && git status --short Cargo.lock | wc -l)"
  gates agent "$D/agent" )
# vendored: through the suites' stand-in for the patch service
stage "$D/app" "$D/home"
out=$(bash "$HERE/../undofail/drive.sh" "${REPO:?the repository, for the scratch driver}" "$D/app" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/app")
echo "== vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); $(cd "$D/app" && grep -A1 '^name = "smallvec"' Cargo.lock | tail -1); $(cd "$D/app" && grep -c 'socket' Cargo.toml) [patch] line(s); cargo build --locked --offline: $(cd "$D/app" && cargo build -q --locked --offline >/dev/null 2>&1; echo exit $?)"
gates vendored "$D/app"
# the control: the user's own path [patch] of the untouched crate
cp -a "$D/base" "$D/ctl"; mkdir "$D/ctl/third_party"; cp -a "$D"/home/registry/src/*/smallvec-1.6.0 "$D/ctl/third_party/smallvec"
rm -f "$D/ctl/third_party/smallvec/.cargo-checksum.json" "$D/ctl/third_party/smallvec/.cargo-ok"
printf '\n[patch.crates-io]\nsmallvec = { path = "third_party/smallvec" }\n' >> "$D/ctl/Cargo.toml"
(cd "$D/ctl" && cargo build -q 2>&1 | tail -1)
echo "== control, no socket-patch: the user's own path [patch] of smallvec 1.6.0"; gates control "$D/ctl"
