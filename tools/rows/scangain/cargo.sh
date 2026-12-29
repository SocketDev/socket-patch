#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh and its scratch_drive test binary)
# cargo.sh <new-work-dir> <cli>: does `trivy fs .` (docs/usage.md's scanner) report more after a
# vendored patch than before it? Real cargo, one dependency (CRATE, VER; default tower 0.5.3)
# whose published .crate carries its own Cargo.lock, a CARGO_HOME of its own outside the project.
# Rows: before; agent (`apply --offline`); vendored (`vendor` through the suites' stand-in
# service, which packs the registry copy); vendored with the VEX document; the controls with no
# socket-patch (`cargo vendor`; the user's own path [patch] of the untouched crate).
# TRIVY, TRIVY_CACHE as ../trivyrows/tv.sh. Refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); D=$W; BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/../trivyrows/lib.sh"
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1; unset CARGO_TARGET_DIR
CRATE=${CRATE:-tower}; VER=${VER:-0.5.3}; FILE=${FILE:-src/lib.rs}
U=eeeeeeee-0000-4000-8000-0000000000e7; PURL=pkg:cargo/$CRATE@$VER
cd "$D" && cargo new -q app 2>/dev/null && cd app || exit 1
printf '%s = "=%s"\n' "$CRATE" "$VER" >> Cargo.toml
cargo build -q 2>&1 | tail -1
printf '/target\n' > .gitignore
git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
cp -a "$D/app" "$D/base"
SRC=$(ls -d "$D"/home/registry/src/*/"$CRATE-$VER")
stage() { python3 "$HERE/../stage.py" "$1" "$U=$PURL=$FILE=$2/$FILE=\n// socket-patched stand-in\n" >/dev/null; }
locks() { (cd "$1" && find . -path ./target -prune -o \( -name Cargo.lock -o -name go.mod -o -name package-lock.json -o -name yarn.lock -o -name Gemfile.lock -o -name composer.lock -o -name 'requirements*.txt' -o -name poetry.lock \) -print | sort | tr '\n' ' '); }
echo "== $(cargo --version | cut -d' ' -f1-2), $("$TRIVY" --version | head -1), $CRATE $VER; its .crate holds a Cargo.lock: $([ -e "$SRC/Cargo.lock" ] && echo "yes, $(grep -c '^\[\[package\]\]' "$SRC/Cargo.lock") packages" || echo no); the project's lock: $(grep -c '^\[\[package\]\]' "$D/base/Cargo.lock") packages"
echo "   lock and manifest files in the project: $(locks "$D/base")"
"$TV" before "$D/base"
cp -a "$D/base" "$D/agent"; cp -a "$D/home" "$D/home-agent"
( export CARGO_HOME=$D/home-agent; stage "$D/agent" "$(ls -d "$D"/home-agent/registry/src/*/"$CRATE-$VER")"
  "$BIN" apply --offline --cwd "$D/agent" >/dev/null 2>&1; echo "== agent: apply --offline exit $?; files: $(locks "$D/agent")"
  "$TV" agent "$D/agent" )
stage "$D/app" "$SRC"
out=$(bash "$HERE/../undofail/drive.sh" "${REPO:?the repository, for the scratch driver}" "$D/app" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/app")
echo "== vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); cargo build --locked --offline: $(cd "$D/app" && cargo build -q --locked --offline >/dev/null 2>&1; echo exit $?); vendor --check: $("$BIN" vendor --check --cwd "$D/app" >/dev/null 2>&1; echo exit $?)"
echo "   files: $(locks "$D/app")"
after vendored "$D/app"
cp -a "$D/base" "$D/cv"; (cd "$D/cv" && cargo vendor -q > "$D/cv.config" 2>/dev/null; mkdir -p .cargo && cp "$D/cv.config" .cargo/config.toml)
echo "== control, no socket-patch: cargo vendor; files: $(locks "$D/cv" | wc -w) lock or manifest files, among them $(cd "$D/cv" && ls vendor/"$CRATE"*/Cargo.lock 2>/dev/null | tr '\n' ' ')"
"$TV" "control: cargo vendor" "$D/cv"
cp -a "$D/base" "$D/ctl"; mkdir "$D/ctl/third_party"; cp -a "$SRC" "$D/ctl/third_party/$CRATE"
rm -f "$D/ctl/third_party/$CRATE/.cargo-checksum.json" "$D/ctl/third_party/$CRATE/.cargo-ok"
printf '\n[patch.crates-io]\n%s = { path = "third_party/%s" }\n' "$CRATE" "$CRATE" >> "$D/ctl/Cargo.toml"
(cd "$D/ctl" && cargo build -q 2>&1 | tail -1)
echo "== control, no socket-patch: the user's own path [patch] of the untouched crate; files: $(locks "$D/ctl")"
"$TV" "control: path patch" "$D/ctl"
