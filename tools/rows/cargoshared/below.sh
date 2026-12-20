#!/bin/bash
# below.sh <work-dir> <cli>: where the build cache is looked for when the
# Cargo project is not at --cwd.
#   sub    - a git checkout whose Cargo project is in svc/, the record in the
#            root .socket/ (hand-staged), `apply` from the root
#   subcwd - the same record under svc/.socket, `apply` from svc/ (control)
#   outer  - a member whose workspace root is a sibling (`package.workspace =
#            "../ws"`): Cargo.lock and target/ are in ws/, `apply` from the member
#   outerroot - the same, the record and `apply` in ws/ (control)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME=$W/home; unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR RUSTFLAGS
q() { "$@" >/dev/null 2>&1; }
sp() { p=$1; shift; (cd "$W/$p" && env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-520 | sed 's/^/    /'; }
run() { p=$1; shift; out=$(sp "$p" "$@" 2>&1); echo "  \$ ($p) socket-patch $*   exit=$?"; printf '%s\n' "$out" | short | head -10; }
build() { (cd "$W/$1" && cargo build --locked 2>&1 | grep -c 'Compiling hex' | sed 's/^/compiled hex: /'; echo "$2/debug/app -> $("$W/$2/debug/app")") | paste -sd' ' | sed "s#^#  \$ ($1) cargo build   #"; }
app() { mkdir -p "$1/src"; printf '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n%s\n[dependencies]\nhex = "=0.4.3"\n' "${2:-}" > "$1/Cargo.toml"
  printf 'fn main() { println!("{}", hex::encode([0xabu8])); }\n' > "$1/src/main.rs"; }
record() { SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3); mkdir -p "$W/after"
  grep -q 'b"0123456789abcdef"' "$SRC/src/lib.rs" && sed 's/b"0123456789abcdef"/b"0123456789ABCDEF"/' "$SRC/src/lib.rs" > "$W/after/lib.rs"
  python3 "$HERE/../nugetout/stage_file.py" "$W/$1" eeeeeeee-0000-4000-8000-00000000000d pkg:cargo/hex@0.4.3 src/lib.rs "$SRC/src/lib.rs" "$W/after/lib.rs" >/dev/null; }
for mode in sub subcwd outer outerroot; do
  rm -rf "$W"/{home,repo,after}; mkdir -p "$W"/{home,repo}; (cd "$W/repo" && q git init)
  echo "== $mode"
  case $mode in
    sub|subcwd) app "$W/repo/svc"; (cd "$W/repo/svc" && q cargo generate-lockfile); build repo/svc repo/svc/target
      if [ $mode = sub ]; then record repo; run repo apply --offline; else record repo/svc; run repo/svc apply --offline; fi
      build repo/svc repo/svc/target ;;
    outer|outerroot) mkdir -p "$W/repo/ws"; printf '[workspace]\nmembers = ["../member"]\nresolver = "2"\n' > "$W/repo/ws/Cargo.toml"
      app "$W/repo/member" 'workspace = "../ws"'; (cd "$W/repo/member" && q cargo generate-lockfile); build repo/member repo/ws/target
      echo "    (Cargo.lock: $(cd "$W/repo" && ls */Cargo.lock | paste -sd' '); target: $(cd "$W/repo" && ls -d */target | paste -sd' '))"
      if [ $mode = outer ]; then record repo/member; run repo/member apply --offline; else record repo/ws; run repo/ws apply --offline; fi
      build repo/member repo/ws/target ;;
  esac
done
