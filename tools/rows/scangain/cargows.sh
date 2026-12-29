#!/bin/bash
# REPO=<repository> (for ../undofail/drive.sh)
# cargows.sh <new-work-dir> <cli>: do cargo's own tree-wide commands take a vendored crate for part
# of the project? Two projects on CRATE VER (default tower 0.5.3): a single package, and a
# workspace root (a `[workspace]` table, a member `crates/lib` that depends on the crate).
# For each: before and after `vendor` (the suites' stand-in service): `cargo metadata --no-deps`
# (the members), `cargo fmt --all -- --check`, `cargo build --workspace --locked --offline`,
# `cargo test --workspace --locked --offline`, `cargo clippy --workspace --locked --offline`,
# `cargo package --list` of the root package (does a publish carry .socket/?).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); D=$W; BIN=$(realpath "$2"); HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CARGO_TERM_COLOR=never; unset CARGO_TARGET_DIR
CRATE=${CRATE:-tower}; VER=${VER:-0.5.3}; FILE=${FILE:-src/lib.rs}
U=eeeeeeee-0000-4000-8000-0000000000e8; PURL=pkg:cargo/$CRATE@$VER
mk() { # mk <dir> <single|ws>
  mkdir -p "$1" && cd "$1" || exit 1
  if [ "$2" = ws ]; then
    mkdir -p src crates/lib/src
    printf '[workspace]\nmembers = ["crates/*"]\n\n[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nlib = { path = "crates/lib" }\n' > Cargo.toml
    printf 'fn main() {\n    println!("{}", lib::f());\n}\n' > src/main.rs
    printf '[package]\nname = "lib"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s = "=%s"\n' "$CRATE" "$VER" > crates/lib/Cargo.toml
    printf 'pub fn f() -> usize {\n    std::mem::size_of::<%s::layer::util::Identity>()\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        assert_eq!(super::f(), 0);\n    }\n}\n' "$CRATE" > crates/lib/src/lib.rs
  else
    mkdir -p src
    printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n%s = "=%s"\n' "$CRATE" "$VER" > Cargo.toml
    printf 'fn main() {\n    println!("{}", std::mem::size_of::<%s::layer::util::Identity>());\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n' "$CRATE" > src/main.rs
  fi
  printf '/target\n' > .gitignore
  cargo build -q 2>&1 | tail -2
  git init -q . 2>/dev/null; git add -A; git -c user.name=row -c user.email=row@example.com commit -qm base
}
rows() { # rows <label> <dir>
  cd "$2" || return
  echo "  [$1] members: $(cargo metadata --no-deps --format-version 1 --offline 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted(p["name"]+" "+p["version"] for p in d["packages"])))' 2>&1 | cut -c1-200)"
  for c in "fmt --all -- --check" "build --workspace --locked --offline" "test --workspace --locked --offline" "clippy --workspace --locked --offline -- -D warnings"; do
    out=$(cargo $c 2>&1); rc=$?
    echo "  [$1] \$ cargo $c   exit $rc; $(printf '%s\n' "$out" | grep -c '^Diff in') files with a diff; $(printf '%s\n' "$out" | grep -i '^error\|^Diff in\|test result' | sed "s|$W|<W>|g" | head -3 | tr '\n' '|' | cut -c1-330)"
  done
  echo "  [$1] \$ cargo package --list --allow-dirty (the root package): $(cargo package --list --allow-dirty --offline 2>/dev/null | grep -c '^\.socket/') files under .socket/ of $(cargo package --list --allow-dirty --offline 2>/dev/null | wc -l)"
  echo "  [$1] git status: $(git status --short | tr '\n' ' ' | cut -c1-200)"
}
for kind in single ws; do
  mk "$D/$kind" $kind
  SRC=$(ls -d "$D"/home/registry/src/*/"$CRATE-$VER")
  echo "== $kind project, $(cargo --version | cut -d' ' -f1-2), $(cargo fmt --version), $CRATE $VER"
  rows "$kind, before" "$D/$kind"
  python3 "$HERE/../stage.py" "$D/$kind" "$U=$PURL=$FILE=$SRC/$FILE=\n// socket-patched stand-in\n" >/dev/null
  out=$(bash "$HERE/../undofail/drive.sh" "${REPO:?}" "$D/$kind" "CARGO_HOME=$D/home" "vendor|--json|--cwd|$D/$kind")
  echo "  \$ socket-patch vendor   $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); the wiring: $(cd "$D/$kind" && grep -A2 '^\[patch' Cargo.toml | tr '\n' ' ' | cut -c1-220)"
  (cd "$D/$kind" && git add -A && git -c user.name=row -c user.email=row@example.com commit -qm vendored)
  rows "$kind, vendored" "$D/$kind"
done
