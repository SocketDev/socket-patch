#!/bin/bash
# usage: rows.sh <work dir> <cli>
# A relative CARGO_HOME (`CARGO_HOME=.cargo-home`): cargo joins it to its own working directory, so a project
# fetched from its root keeps its registry under <project>/.cargo-home. Agent mode on real `hex` 0.4.3 with an
# offline record (../stage.py), the CLI started in the project and from the parent with `--cwd`.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTFLAGS
E="SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1"
mk() { # CARGO_HOME value
  rm -rf "$W/proj" "$W/.cargo-home"; mkdir -p "$W/proj/src"
  printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > "$W/proj/Cargo.toml"
  printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$W/proj/src/main.rs"
  (cd "$W/proj" && CARGO_HOME=$1 cargo fetch >/dev/null 2>&1) || { echo "cargo fetch failed"; exit 1; }
  SRC=$(ls -d "$W"/proj/.cargo-home/registry/src/*/hex-0.4.3)
  python3 "$HERE/../stage.py" "$W/proj" eeeeeeee-0000-4000-8000-00000000000d=pkg:cargo/hex@0.4.3=src/lib.rs="$SRC/src/lib.rs"='\n// socket-patched\n' >/dev/null
}
row() { # label CARGO_HOME start-dir args...
  local label=$1 ch=$2 dir=$3; shift 3
  mk "$ch"
  out=$(cd "$dir" && env $E CARGO_HOME="$ch" "$BIN" "$@" 2>&1); c=$?
  printf '%-34s exit %s | registry copy: %s | cargo home cargo used: %s\n' "$label" $c "$(tail -1 "$SRC/src/lib.rs" | grep -q socket-patched && echo patched || echo unpatched)" "${SRC#$W/}"
  printf '%s\n' "$out" | sed "s#$W/##g" | grep -v '^$' | cut -c1-300 | head -${LINES_OUT:-4} | sed 's/^/      /'
  [ -n "${CHECK:-}" ] && { out=$(cd "$dir" && env $E CARGO_HOME="$ch" "$BIN" $CHECK 2>&1); echo "      \$ $CHECK: exit $? $(printf '%s' "$out" | grep -v '^$' | head -2 | cut -c1-200 | tr '\n' ' ')"; }
}
row "absolute, started in the project" "$W/proj/.cargo-home" "$W/proj" apply --offline
row "absolute, --cwd from the parent"  "$W/proj/.cargo-home" "$W"      apply --offline --cwd proj
row "relative, started in the project" ".cargo-home"         "$W/proj" apply --offline
row "relative, --cwd from the parent"  ".cargo-home"         "$W"      apply --offline --cwd proj
