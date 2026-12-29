#!/bin/bash
# cargoclone.sh <new-work-dir> <cli>: goclone.sh's question for an ecosystem patched in place.
# Machine A builds a project on the real hex 0.4.3 with a CARGO_HOME of its own, takes a patch
# with a real `scan --mode agent --yes` (goapi.py) and commits .socket/. Machine B is a clone
# with an empty CARGO_HOME. Rows on B: the checks and `apply` before any cargo command, the
# scan (the recorded patch on offer), the install the messages name (`cargo fetch`), the scan
# and the checks again, the build; then a newer patch through the scan.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
PURL=pkg:cargo/hex@0.4.3; FILE=src/lib.rs; PORT=${PORT:-8841}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost CARGO_TERM_COLOR=never
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTFLAGS
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
machine() { export CARGO_HOME="$W/$1/home" HOME="$W/$1/h"; mkdir -p "$CARGO_HOME" "$HOME"; P="$W/$1/app"; }
src() { ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3 2>/dev/null | head -1; }
api() { [ -n "${APID:-}" ] && kill "$APID" 2>/dev/null; GOAPI_SEED=$1 python3 "$HERE/goapi.py" $PORT "$W/api.log" "$PURL" "$FILE" "$W/lib.rs.pristine" & APID=$!; sleep 0.8; }
trap '[ -n "${APID:-}" ] && kill "$APID" 2>/dev/null' EXIT
sp() { (cd "$P" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" > "$W/c.out" 2> "$W/c.err"); local rc=$?
  echo "  \$ socket-patch $(echo "$*" | sed 's| --api-url.*||')   exit $rc"; cat "$W/c.out" "$W/c.err" | grep -v -e '^$' -e 'api-token does not look' -e 'Got: tok' | sed "s|$W|<W>|g" | head -${N:-6} | cut -c1-330 | sed 's/^/      /'; return $rc; }
state() { local d; d=$(src); echo "  [$1] the crate unpacked in this machine's cache: $([ -n "$d" ] && echo yes || echo no); its $FILE ends: $([ -n "$d" ] && tail -c 30 "$d/$FILE" | tr '\n' ' '); manifest: $(python3 -c "import json;print(json.load(open('$P/.socket/manifest.json'))['patches']['$PURL']['uuid'][:8])" 2>/dev/null || echo none); git status: $(cd "$P" && git status --short | tr '\n' ';')"; }
build() { (cd "$P" && cargo build --locked > "$W/build.log" 2>&1; echo "  \$ cargo build --locked   exit $?; hex compiled in this build: $(grep -c 'Compiling hex' "$W/build.log")"); }
machine a; mkdir -p "$P/src"; cd "$P" && git init -q .
printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nhex = "=0.4.3"\n' > Cargo.toml
printf 'fn main() { println!("{}", hex::encode("ab")); }\n' > src/main.rs; printf '/target\n' > .gitignore
cargo build > "$W/a.build.log" 2>&1 || { echo "cargo build failed"; tail -5 "$W/a.build.log"; exit 1; }
cp "$(src)/$FILE" "$W/lib.rs.pristine"
(git add -A; git -c user.email=a@b.c -c user.name=a commit -qm init) >/dev/null 2>&1; cd "$W"
echo "== $(cargo --version), $PURL"
echo "-- machine A (built the project; the crate is unpacked in its cache): the first patch"
api 0; sp scan --mode agent --yes $API; (cd "$P" && git add -A; git -c user.email=a@b.c -c user.name=a commit -qm patched) >/dev/null 2>&1; state A; build
echo "-- machine B: a fresh clone, an empty CARGO_HOME, before any cargo command"
machine b; git clone -q "$W/a/app" "$P"; state B
sp apply --check; sp apply $API; sp scan --mode agent --yes $API; N=3 sp vex --product pkg:generic/app@1.0.0 --output "$W/b.vex.json"; state B
echo "-- the install the messages name: cargo fetch"
(cd "$P" && cargo fetch --locked > "$W/fetch.log" 2>&1; echo "  \$ cargo fetch --locked   exit $?"); state B
sp apply --check; sp scan --mode agent --yes $API; state B; sp apply --check; build; N=3 sp vex --product pkg:generic/app@1.0.0 --output "$W/b.vex.json"
echo "-- the other order on a second clone: cargo build first (the pristine crate is compiled), then apply"
machine b2; git clone -q "$W/a/app" "$P"; build; sp apply $API; state B2; build; sp apply --check
echo "-- the service publishes a newer patch; machine B (the crate unpacked and patched) scans"
machine b; api 1; sp scan --mode agent --yes $API; state B; sp apply --check; build
