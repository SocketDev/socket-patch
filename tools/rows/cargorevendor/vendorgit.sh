#!/bin/bash
# vendorgit.sh <cli> <new work dir> <same|changed>: a `cargo vendor` tree whose `hex` 0.4.3 comes from a git repository
# (a fork with the published bytes, or with one line of the patched file changed), not from crates.io. MIXED=1 adds a
# crates.io crate (cfg-if), so cargo prints `[source.crates-io]` too; without it the tree holds the git crate alone.
# The patch is for pkg:cargo/hex@0.4.3 as published. scan, scan --mode agent, the build, apply --check, vex, rollback.
BIN=$1; D=$2; KIND=$3; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18494}
export CARGO_HOME=$D/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost; unset CARGO_TARGET_DIR
export GIT_CONFIG_GLOBAL=$D/gitconfig GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
mkdir -p "$D" && cd "$D" || exit 1
# the published crate, to fork: fetch it through a throwaway project
cargo new -q --vcs none seed && (cd seed && printf 'hex = "=0.4.3"\n' >> Cargo.toml && cargo fetch -q) || exit 1
PUB=$(ls -d $CARGO_HOME/registry/src/*/hex-0.4.3)
mkdir fork && cp -r "$PUB/." fork/ && rm -f fork/.cargo-ok fork/.cargo_vcs_info.json fork/Cargo.toml.orig
[ "$KIND" = changed ] && sed -i 's|^//! Encoding and decoding hex strings.|//! Encoding and decoding hex strings (a fork).|' fork/src/lib.rs
(cd fork && git init -q -b main && git add -A && git commit -q -m fork)
cargo new -q --vcs none app && cd app || exit 1
printf 'hex = { git = "file://%s/fork" }\n' "$D" >> Cargo.toml; [ -n "$MIXED" ] && printf 'cfg-if = "=1.0.0"\n' >> Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > src/main.rs
cargo build 2>&1 | tail -1
mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config.toml
echo "-- config:"; grep -v "^$" .cargo/config.toml | sed "s/^/   /"; echo "-- lock: $(grep -A3 'name = "hex"' Cargo.lock | tr '\n' ' ')"
echo "-- checksum package: $(python3 -c "import json;print(json.load(open('vendor/hex/.cargo-checksum.json'))['package'])")"
echo "-- fork file equals the published one: $(cmp -s vendor/hex/src/lib.rs "$PUB/src/lib.rs" && echo yes || echo no)"
sed 's/0123456789abcdef/0123456789ABCDEF/' "$PUB/src/lib.rs" > "$D/lib.patched.rs"
python3 "$TOOLS/cargovendor/cargoapi.py" "$PORT" "$D/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 \
  src/lib.rs "$PUB/src/lib.rs" "$D/lib.patched.rs" & APIPID=$!; sleep 1
app() { cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)"; }
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
st() { echo "  [state] tree copy: $(grep -c 0123456789ABCDEF vendor/hex/src/lib.rs) (2=patched)"; }
echo "== before"; app; st
echo "== scan (report only)"; sp scan $API | tail -6
echo "== scan --mode agent --yes"; sp scan --mode agent --yes $API | tail -9; app; st
echo "   asked of the API: $(grep -c POST "$D/api.log") batch calls; purls: $(grep -o 'pkg:cargo/[a-z0-9@.]*' "$D/api.log" | sort -u | tr '\n' ' ')"
echo "== apply --check"; sp apply --check --offline | tail -4
echo "== vex"; sp vex --offline --output "$D/vex1.json" | tail -5; python3 - "$D/vex1.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1])); print("  statements:", [(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])
except Exception as e: print("  no document:", e)
PY
echo "== rollback --yes --offline"; sp rollback --yes --offline | tail -5; app; st
kill $APIPID
