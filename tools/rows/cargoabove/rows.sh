#!/bin/bash
# rows.sh <cli> <work> <repo-checkout>: `vex` over a hosted Cargo pin (the repository's redirect fixture
# `cargo/cargo/basic/expected`, serde 1.0.190) with and without a `.cargo/config.toml` above the repository
# root, and with no copy, a patched, an unpatched and an edited copy of the crate in the registry cache. The record
# comes from viewapi.py. Prints the exit status, the statements and the first warning.
SP=$(realpath "$1"); W=$(realpath -m "$2"); REPO=$(realpath "$3"); HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18612}
rm -rf "$W"; mkdir -p "$W"; printf 'pub fn f() {}\n' > "$W/before.rs"; printf 'pub fn f() {}\n// patched\n' > "$W/after.rs"
python3 "$HERE/viewapi.py" $PORT "$W/api.log" pkg:cargo/serde@1.0.190 55555555-5555-5555-5555-555555555555 src/lib.rs "$W/before.rs" "$W/after.rs" & API=$!; sleep 1
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
for above in none unrelated replace patch; do for copy in none patched unpatched edited; do
  R=$W/$above-$copy; mkdir -p "$R/outer/repo/src" "$R/home"; P=$R/outer/repo
  cp -r "$REPO/crates/socket-patch-core/tests/fixtures/redirect/cargo/cargo/basic/expected/." "$P/"; echo 'fn main() {}' > "$P/src/main.rs"; git init -q "$P"
  export HOME=$R/home CARGO_HOME=$R/home/.cargo
  case $above in
    unrelated) mkdir -p "$R/outer/.cargo"; printf '[build]\njobs = 2\n' > "$R/outer/.cargo/config.toml" ;;
    replace) mkdir -p "$R/outer/.cargo" "$R/outer/vendor/serde-1.0.190/src"
      printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n' "$R/outer/vendor" > "$R/outer/.cargo/config.toml"
      printf '[package]\nname = "serde"\nversion = "1.0.190"\n' > "$R/outer/vendor/serde-1.0.190/Cargo.toml"; cp "$W/before.rs" "$R/outer/vendor/serde-1.0.190/src/lib.rs"
      echo '{"files":{}}' > "$R/outer/vendor/serde-1.0.190/.cargo-checksum.json" ;;
    patch) mkdir -p "$R/outer/.cargo" "$R/outer/local-serde/src"
      printf '[patch."sparse+https://patch.socket.dev/patch-registry/cargo/11111111-1111-1111-1111-111111111111/55555555-5555-5555-5555-555555555555/index/"]\nserde = { path = "%s" }\n' "$R/outer/local-serde" > "$R/outer/.cargo/config.toml"
      printf '[package]\nname = "serde"\nversion = "1.0.190"\n' > "$R/outer/local-serde/Cargo.toml"; cp "$W/before.rs" "$R/outer/local-serde/src/lib.rs" ;;
  esac
  if [ $copy != none ]; then C=$CARGO_HOME/registry/src/patch.socket.dev-0123456789abcdef/serde-1.0.190; mkdir -p "$C/src"
    printf '[package]\nname = "serde"\nversion = "1.0.190"\n' > "$C/Cargo.toml"; echo '{"v":1}' > "$C/.cargo-ok"
    case $copy in patched) cp "$W/after.rs" "$C/src/lib.rs" ;; unpatched) cp "$W/before.rs" "$C/src/lib.rs" ;;
      edited) echo 'pub fn f() { /* edited in the cache */ }' > "$C/src/lib.rs" ;; esac; fi
  out=$(cd "$P" && "$SP" vex --api-url http://127.0.0.1:$PORT --api-token tok --org o --product pkg:generic/app@1 -O - 2>"$R/err.txt"); rc=$?
  st=$(printf '%s' "$out" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')
  printf '[config above: %-9s copy in the cache: %-9s] vex exit %s  %-13s | %s\n' "$above" "$copy" "$rc" "$st" "$(grep -v 'api-token\|Got: tok' "$R/err.txt" | grep -m2 -i 'warning\|error\|omitting' | cut -c1-230 | tr '\n' ' ')"
done; done
kill $API
