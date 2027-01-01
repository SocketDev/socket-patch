#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh and its scratch_drive test binary)
# rows.sh <new-work-dir> <cli> <direct|transitive>: cargo-chef's Docker recipe before and
# after socket-patch vendors a crate. Real cargo and cargo-chef, a CARGO_HOME of its own.
#   direct:     app -> smallvec =1.6.0 (the patched crate)
#   transitive: app -> log =0.4.14 -> cfg-if 1.0.0 (the patched crate)
# Each row: `cargo chef prepare` in the project; `cargo chef cook` in a directory that
# holds the recipe alone, on an empty cargo home (the cached layer); then the project
# copied over it and `cargo build --locked` (the final layer).
# Rows: before the scan; vendored (`vendor` through the suites' stand-in service);
# vendored with `.socket/vendor` copied beside the recipe (the remedy); the control
# (the user's own path `[patch]` of the untouched crate, no socket-patch).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
D=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); KIND=$3; HERE=$(cd "$(dirname "$0")" && pwd)
ROWS=${ROWS:-$HERE/..}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CARGO_TERM_COLOR=never; unset CARGO_TARGET_DIR
U=eeeeeeee-0000-4000-8000-0000000000d1
cd "$D" && cargo new -q app 2>/dev/null && cd app || exit 1
if [ "$KIND" = direct ]; then
  CR=smallvec; CV=1.6.0
  printf 'smallvec = "=1.6.0"\n' >> Cargo.toml
  printf 'fn main() {\n    let mut v: smallvec::SmallVec<[u8; 4]> = smallvec::SmallVec::new();\n    v.push(1);\n    println!("len {}", v.len());\n}\n' > src/main.rs
else
  CR=cfg-if; CV=1.0.0
  printf 'log = "=0.4.14"\n' >> Cargo.toml
  printf 'fn main() {\n    log::info!("x");\n    println!("max level {:?}", log::max_level());\n}\n' > src/main.rs
  cargo generate-lockfile -q 2>&1 | tail -1; cargo update -q -p cfg-if --precise 1.0.0 2>&1 | tail -1
fi
PURL=pkg:cargo/$CR@$CV
cargo build -q 2>&1 | tail -1
printf '/target\n' > .gitignore
git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
cp -a "$D/app" "$D/base"
n=0
chef() { # chef <label> <project> [copy .socket/vendor beside the recipe]
  n=$((n+1)); local L=$1 P=$2 K=$D/cook$n out rc
  (cd "$P" && cargo chef prepare --recipe-path "$D/recipe$n.json" >/dev/null 2>&1); echo "  [$L] cargo chef prepare: exit $?; manifests in the recipe: $(python3 -c "import json,sys;r=json.load(open(sys.argv[1]));print(', '.join(m['relative_path'] for m in r['skeleton']['manifests']))" "$D/recipe$n.json" 2>&1 | cut -c1-200)"
  mkdir -p "$K"; cp "$D/recipe$n.json" "$K/recipe.json"
  [ -n "${3:-}" ] && { mkdir -p "$K/.socket"; cp -a "$P/.socket/vendor" "$K/.socket/"; }
  out=$(cd "$K" && CARGO_HOME=$D/cookhome$n cargo chef cook --recipe-path recipe.json 2>&1); rc=$?
  echo "  [$L] cargo chef cook (the recipe alone${3:+, .socket/vendor beside it}): exit $rc  $(printf '%s' "$out" | grep -E '^(error|Caused by|  [a-z].*(No such file|failed)|warning: Patch)' | head -4 | tr '\n' '|' | sed "s#$D#<work>#g" | cut -c1-500)$(printf '%s' "$out" | grep -E 'Finished' | tail -1)"
  (cd "$P" && git ls-files -co --exclude-standard | grep -v '^target/' | tar -cf - -T -) | (cd "$K" && tar -xf -) || echo "  [$L] COPY FAILED"
  out=$(cd "$K" && CARGO_HOME=$D/cookhome$n cargo build --locked 2>&1); rc=$?
  echo "  [$L] the project copied over it, cargo build --locked: exit $rc  $(printf '%s' "$out" | grep -E '^error|Finished' | head -2 | tr '\n' '|' | cut -c1-300) crates compiled again: $(printf '%s' "$out" | grep -c '^ *Compiling')"
}
plain() { # plain <label> <project> [copy .socket/vendor]: COPY Cargo.toml Cargo.lock ./ ; a stub main ; cargo build --locked
  n=$((n+1)); local L=$1 P=$2 K=$D/cook$n out rc
  mkdir -p "$K/src"; cp "$P/Cargo.toml" "$P/Cargo.lock" "$K/"; printf 'fn main() {}\n' > "$K/src/main.rs"
  [ -n "${3:-}" ] && { mkdir -p "$K/.socket"; cp -a "$P/.socket/vendor" "$K/.socket/"; }
  out=$(cd "$K" && CARGO_HOME=$D/cookhome$n cargo build --locked 2>&1); rc=$?
  echo "  [$L] COPY Cargo.toml Cargo.lock${3:+ and .socket/vendor}; a stub main; cargo build --locked: exit $rc  $(printf '%s' "$out" | grep -E '^(error|Caused by)|No such file|Finished' | head -3 | tr '\n' '|' | sed "s#$D#<work>#g" | cut -c1-420)"
}
stage() {
  local src; src=$(ls -d "$2"/registry/src/*/$CR-$CV)
  mkdir -p "$D/after"; { cat "$src/src/lib.rs"; printf '\n// socket-patched stand-in\n'; } > "$D/after/lib.rs"
  python3 "$ROWS/nugetout/stage_file.py" "$1" $U $PURL src/lib.rs "$src/src/lib.rs" "$D/after/lib.rs" >/dev/null
}
echo "== $KIND: before the scan ($CR $CV from crates.io)"; chef before "$D/base"; plain before "$D/base"
stage "$D/app" "$D/home"
out=$(bash "$ROWS/undofail/drive.sh" "${REPO:?the repository, for the scratch driver}" "$D/app" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/app")
echo "== $KIND: vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); $(cd "$D/app" && grep -A1 "^name = \"$CR\"" Cargo.lock | tail -1); $(cd "$D/app" && grep -c 'socket' Cargo.toml) [patch] line(s); cargo build --locked --offline: $(cd "$D/app" && cargo build -q --locked --offline >/dev/null 2>&1; echo exit $?)"
(cd "$D/app" && git add -A && git -c user.name=row -c user.email=row@example.com commit -qm vendored)
chef vendored "$D/app"
chef vendored+copy "$D/app" copy
plain vendored "$D/app"
plain vendored+copy "$D/app" copy
cp -a "$D/base" "$D/ctl"; mkdir "$D/ctl/third_party"; cp -a "$D"/home/registry/src/*/$CR-$CV "$D/ctl/third_party/$CR"
rm -f "$D/ctl/third_party/$CR/.cargo-checksum.json" "$D/ctl/third_party/$CR/.cargo-ok"
printf '\n[patch.crates-io]\n%s = { path = "third_party/%s" }\n' $CR $CR >> "$D/ctl/Cargo.toml"
(cd "$D/ctl" && cargo build -q 2>&1 | tail -1; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm control)
echo "== $KIND: control, no socket-patch: the user's own path [patch] of the untouched $CR $CV"; chef control "$D/ctl"; plain control "$D/ctl"
