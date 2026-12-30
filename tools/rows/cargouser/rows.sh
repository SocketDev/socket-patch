#!/bin/bash
# rows.sh <cli> <work> <rows-dir> [row ...]: the undo of a hosted Cargo pin where crates.io is replaced in the
# USER's cargo config ($CARGO_HOME/config.toml), not the project's (L1592; the 12-30 03Z entry's "by reading,
# not run" line).
#
# <work> must hold: seed/ (a project locked by real cargo on serde 1.0.190), vendor/ (`cargo vendor` of it),
# mirror/ (a sparse index: the six crates' files from index.crates.io and a config.json whose `dl` is
# static.crates.io). The pin is written by hand in the shape of the rewriter's golden fixture
# (core tests/fixtures/redirect/cargo/cargo/basic/expected): the declaration's `registry =`, the lock block's
# `source` and `checksum`, and the `[registries.socket-patch-<uuid>]` block of `.cargo/config.toml`.
#
# Rows: none (no user config), user-mirror (a sparse registry mirror on loopback), user-dir (a directory
# source), user-mirror-closed (the same mirror, crates.io refused: every proxy variable names a closed port).
# Each: cargo reads the lock before the pin (`cargo metadata --locked`), `rollback` (or UNDO="remove <purl>"),
# the lock against the one cargo wrote, the manifest against the seed's, what is left of .cargo/config.toml,
# then `cargo metadata --locked` again under the row's config.
SP=$(realpath "$1"); W=$(realpath "$2"); ROWS=$(realpath "$3"); shift 3
PORT=${PORT:-18621}; MPORT=${MPORT:-18622}; U=55555555-5555-5555-5555-555555555555
IDX="sparse+https://patch.socket.dev/patch-registry/cargo/11111111-1111-1111-1111-111111111111/$U/index/"
UNDO=${UNDO:-rollback}
printf 'pub fn f() {}\n' > "$W/before.rs"; printf 'pub fn f() {}\n// patched\n' > "$W/after.rs"
python3 "$ROWS/cargoabove/viewapi.py" $PORT "$W/api.log" pkg:cargo/serde@1.0.190 $U src/lib.rs "$W/before.rs" "$W/after.rs" & API=$!
(cd "$W/mirror" && exec python3 -m http.server $MPORT --bind 127.0.0.1 > "$W/mirror.log" 2>&1) & MIR=$!
sleep 1; trap 'kill $API $MIR 2>/dev/null' EXIT
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
A="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
for row in ${*:-none user-mirror user-dir user-mirror-closed}; do
  R=$W/run-$row-${UNDO%% *}; rm -rf "$R"; mkdir -p "$R/home/.cargo"; P=$R/repo; cp -r "$W/seed" "$P"; rm -rf "$P/target"
  export HOME=$R/home CARGO_HOME=$R/home/.cargo; OFF=""
  case $row in
    user-mirror*) printf '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+http://127.0.0.1:%s/"\n' $MPORT > "$CARGO_HOME/config.toml" ;;
    user-dir) printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n' "$W/vendor" > "$CARGO_HOME/config.toml"; OFF=--offline ;;
  esac
  (cd "$P" && cargo metadata --locked $OFF --format-version 1 > /dev/null 2> "$R/before.err"); before=$?
  cp "$P/Cargo.lock" "$R/cargo-wrote.lock"; cp "$P/Cargo.toml" "$R/cargo-wrote.toml"
  # the pin, as the rewriter's golden writes it
  sed -i "s|^serde = \"1.0.190\"|serde = { version = \"1.0.190\", registry = \"socket-patch-$U\" }|" "$P/Cargo.toml"
  python3 - "$P/Cargo.lock" "$IDX" <<'EOF'
import re, sys
p, idx = sys.argv[1], sys.argv[2]; t = open(p).read()
blk = re.search(r'\[\[package\]\]\nname = "serde"\nversion = "1\.0\.190"\nsource = "[^"]+"\nchecksum = "[0-9a-f]+"', t).group(0)
new = '[[package]]\nname = "serde"\nversion = "1.0.190"\nsource = "%s"\nchecksum = "%s"' % (idx, "deadbeef" * 8)
open(p, "w").write(t.replace(blk, new))
EOF
  mkdir -p "$P/.cargo"; printf '[registries.socket-patch-%s]\nindex = "%s"\n' $U "$IDX" > "$P/.cargo/config.toml"
  git init -q "$P"; git -C "$P" add -A; git -C "$P" -c user.name=t -c user.email=t@example.invalid commit -qm pinned
  if [ $row = user-mirror-closed ]; then
    (cd "$P" && HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 \
       NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost "$SP" $UNDO --json $A > "$R/out.json" 2> "$R/err.txt"); rc=$?
  else
    (cd "$P" && NO_PROXY=127.0.0.1,localhost "$SP" $UNDO --json $A > "$R/out.json" 2> "$R/err.txt"); rc=$?
  fi
  lock=$(cmp -s "$P/Cargo.lock" "$R/cargo-wrote.lock" && echo "byte for byte" || echo "DIFFERS ($(grep -c patch.socket.dev "$P/Cargo.lock") lines name the registry)")
  toml=$(cmp -s "$P/Cargo.toml" "$R/cargo-wrote.toml" && echo "byte for byte" || echo DIFFERS)
  cfg=$([ -e "$P/.cargo/config.toml" ] && echo "kept ($(grep -c patch.socket.dev "$P/.cargo/config.toml") lines)" || echo gone)
  (cd "$P" && cargo metadata --locked $OFF --format-version 1 > /dev/null 2> "$R/after.err"); after=$?
  sum=$(python3 - "$R/out.json" <<'EOF'
import json, sys
try: d = json.load(open(sys.argv[1]))
except Exception as e: print("no json:", e); sys.exit()
codes = sorted({w.get("code", "?") for w in d.get("warnings", [])} | {e.get("errorCode") or e.get("code") or "" for e in d.get("events", []) if e.get("errorCode") or e.get("code")})
print("status=%s summary=%s codes=%s" % (d.get("status"), json.dumps(d.get("summary"), separators=(",", ":"))[:160], ",".join(codes)))
EOF
)
  printf '[%-18s] cargo --locked before: %s | %s exit %s | lock: %s | manifest: %s | .cargo/config.toml: %s | cargo --locked after: %s\n    %s\n' \
    "$row" "$before" "${UNDO%% *}" "$rc" "$lock" "$toml" "$cfg" "$after" "$sum"
  [ $after != 0 ] && sed 's/^/    cargo: /' "$R/after.err" | head -4
  [ $rc != 0 ] && grep -v 'api-token' "$R/out.json" "$R/err.txt" | cut -c1-600 | head -6 | sed 's/^/    /'
done
