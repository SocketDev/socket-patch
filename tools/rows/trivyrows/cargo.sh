#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh and its scratch_drive test binary)
# cargo.sh <new-work-dir> <cli>: the documented `trivy fs --vex socket.vex.json --show-suppressed .`
# over a Cargo project. Real cargo, smallvec 1.6.0 (Trivy: CVE-2021-25900), a CARGO_HOME of its
# own; the staged record claims that advisory (STAGE_VULNS). Rows: before; agent (`apply
# --offline`); vendored (`vendor` through the suites' stand-in service); the control (the user's
# own path [patch] of the untouched crate, no socket-patch). TRIVY, TRIVY_CACHE as tv.sh.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); D=$W; BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/lib.sh"
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1; unset CARGO_TARGET_DIR
export STAGE_VULNS=${STAGE_VULNS:-'{"GHSA-43w2-9j62-hq99":{"cves":["CVE-2021-25900"],"summary":"s","severity":"critical","description":"d"}}'}
U=eeeeeeee-0000-4000-8000-0000000000d1; PURL=pkg:cargo/smallvec@1.6.0
cd "$D" && cargo new -q app 2>/dev/null && cd app || exit 1
printf 'smallvec = "=1.6.0"\n' >> Cargo.toml
printf 'fn main() {\n    let mut v: smallvec::SmallVec<[u8; 4]> = smallvec::SmallVec::new();\n    v.push(1);\n    println!("len {}", v.len());\n}\n' > src/main.rs
cargo build -q 2>&1 | tail -1
printf '/target\n' > .gitignore
git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
cp -a "$D/app" "$D/base"
stage() { # stage <project> <cargo home>
  local src; src=$(ls -d "$2"/registry/src/*/smallvec-1.6.0)
  python3 "$HERE/../stage.py" "$1" "$U=$PURL=src/lib.rs=$src/src/lib.rs=\n// socket-patched stand-in\n" >/dev/null
}
lockline() { (cd "$1" && grep -A3 '^name = "smallvec"' Cargo.lock | grep -v '^name\|^$\|^\[\[' | tr '\n' ' ' | sed 's|[0-9a-f]\{64\}|<sha256>|'); }
echo "== $(cargo --version | cut -d' ' -f1-2), $("$TRIVY" --version | head -1), smallvec 1.6.0"
"$TV" before "$D/base"
cp -a "$D/base" "$D/agent"; cp -a "$D/home" "$D/home-agent"
( export CARGO_HOME=$D/home-agent; stage "$D/agent" "$D/home-agent"
  "$BIN" apply --offline --cwd "$D/agent" >/dev/null 2>&1; echo "== agent: apply --offline exit $?; the lock: $(lockline "$D/agent")"
  after agent "$D/agent" )
stage "$D/app" "$D/home"
out=$(bash "$HERE/../undofail/drive.sh" "${REPO:?the repository, for the scratch driver}" "$D/app" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/app")
echo "== vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); the lock: $(lockline "$D/app"); cargo build --locked --offline: $(cd "$D/app" && cargo build -q --locked --offline >/dev/null 2>&1; echo exit $?)"
after vendored "$D/app"
cp -a "$D/base" "$D/ctl"; mkdir "$D/ctl/third_party"; cp -a "$D"/home/registry/src/*/smallvec-1.6.0 "$D/ctl/third_party/smallvec"
rm -f "$D/ctl/third_party/smallvec/.cargo-checksum.json" "$D/ctl/third_party/smallvec/.cargo-ok"
printf '\n[patch.crates-io]\nsmallvec = { path = "third_party/smallvec" }\n' >> "$D/ctl/Cargo.toml"
(cd "$D/ctl" && cargo build -q 2>&1 | tail -1)
echo "== control, no socket-patch: the user's own path [patch] of smallvec 1.6.0; the lock: $(lockline "$D/ctl")"
"$TV" control "$D/ctl"
