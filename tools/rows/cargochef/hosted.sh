#!/bin/bash
# hosted.sh <new-work-dir> <hosted project> : the Docker dependency layer of a hosted Cargo
# project (the checkout ../auditrows/hold.patch holds open with its stand-in registry).
# Rows: the hand-written layer (COPY Cargo.toml Cargo.lock ./, a stub main, cargo build
# --locked) without and with .cargo/config.toml; cargo-chef's recipe (prepare, cook over
# the recipe alone, the project copied over it). Every build runs on an empty cargo home.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
D=$(mkdir -p "$1" && cd "$1" && pwd); P=$(realpath "$2")
export NO_COLOR=1 CARGO_TERM_COLOR=never; unset CARGO_TARGET_DIR
mask() { sed -E "s#$D#<work>#g; s#(sparse\+)?https?://127\.0\.0\.1:[0-9]+/[^ \`\"']*#<the pin's index URL>#g"; }
n=0
plain() { # plain <label> [config]
  n=$((n+1)); local K=$D/layer$n out rc
  mkdir -p "$K/src"; cp "$P/Cargo.toml" "$P/Cargo.lock" "$K/"; printf 'fn main() {}\n' > "$K/src/main.rs"
  [ -n "${2:-}" ] && { mkdir -p "$K/.cargo"; cp "$P/.cargo/config.toml" "$K/.cargo/"; }
  out=$(cd "$K" && CARGO_HOME=$D/home$n cargo build --locked 2>&1); rc=$?
  echo "  [$1] COPY Cargo.toml Cargo.lock${2:+ and .cargo/config.toml}; a stub main; cargo build --locked: exit $rc  $(printf '%s' "$out" | grep -E '^(error|Caused by)|^  [a-z]|Finished' | head -4 | tr '\n' '|' | mask | cut -c1-520)"
}
plain hosted
plain hosted+config config
n=$((n+1)); K=$D/layer$n
(cd "$P" && CARGO_HOME=$D/home-prepare cargo chef prepare --recipe-path "$D/recipe.json" >/dev/null 2>&1); echo "  [hosted] cargo chef prepare: exit $?; the recipe holds: $(python3 -c "import json,sys;r=json.load(open(sys.argv[1]))['skeleton'];print('manifests', [m['relative_path'] for m in r['manifests']], '| config_file', 'yes' if r.get('config_file') else 'no', '| lock_file', 'yes' if r.get('lock_file') else 'no')" "$D/recipe.json" 2>&1)"
mkdir -p "$K"; cp "$D/recipe.json" "$K/"
out=$(cd "$K" && CARGO_HOME=$D/home$n cargo chef cook --recipe-path recipe.json 2>&1); rc=$?
echo "  [hosted] cargo chef cook (the recipe alone): exit $rc  $(printf '%s' "$out" | grep -E '^(error|Caused by)|^  [a-z]|Finished' | head -4 | tr '\n' '|' | mask | cut -c1-520)"
(cd "$P" && find . -type f -not -path './target/*' -not -path './supply-chain/*' | tar -cf - -T -) | (cd "$K" && tar -xf -)
out=$(cd "$K" && CARGO_HOME=$D/home$n cargo build --locked 2>&1); rc=$?
echo "  [hosted] the project copied over it, cargo build --locked: exit $rc  $(printf '%s' "$out" | grep -E '^error|Finished' | head -2 | tr '\n' '|' | mask | cut -c1-300) crates compiled again: $(printf '%s' "$out" | grep -c '^ *Compiling')"
