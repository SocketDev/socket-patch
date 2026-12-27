#!/bin/bash
# wsvendor.sh <cli> <new work dir>: a cargo workspace whose root holds `vendor/` and the config `cargo vendor`
# prints; agent mode from the root and from a member (`--cwd app`), in a git checkout rooted at the workspace
# and with no git at all. Real cargo, hex 0.4.3; ../cargovendor/cargoapi.py. The member is made with
# `--vcs none`: `cargo new` otherwise makes it a repository of its own, which is #3042's layout.
BIN=$1; D=$2; TOOLS=${TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; PORT=${PORT:-18483}
[ -e "$D" ] && { echo "work dir exists"; exit 1; }
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
mkdir -p "$D/base/ws" && cd "$D/base/ws" || exit 1
export CARGO_HOME=$D/base/home
printf '[workspace]\nmembers = ["app"]\nresolver = "2"\n' > Cargo.toml
cargo new -q --vcs none app 2>/dev/null; printf 'hex = "=0.4.3"\n' >> app/Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > app/src/main.rs
cargo build 2>&1 | tail -1
mkdir -p .cargo && cargo vendor 2>/dev/null > .cargo/config.toml
sed 's/0123456789abcdef/0123456789ABCDEF/' vendor/hex/src/lib.rs > "$D/lib.patched.rs"
python3 "$TOOLS/cargovendor/cargoapi.py" "$PORT" "$D/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 \
  src/lib.rs vendor/hex/src/lib.rs "$D/lib.patched.rs" & APIPID=$!; sleep 1
sp() { "$BIN" "$@" 2>&1 | grep -v 'api-token\|Got: tok'; echo "  exit ${PIPESTATUS[0]}"; }
n=0
for git in nogit git; do for row in "." "app"; do
  n=$((n+1)); R=$D/r$n; mkdir -p $R; cp -a "$D/base/ws" $R/ws; cp -a "$D/base/home" $R/home; export CARGO_HOME=$R/home
  [ $git = git ] && (cd $R/ws && git init -q . && printf 'target\n' > .gitignore && git add -A >/dev/null 2>&1 && git -c user.name=t -c user.email=t@example.invalid commit -qm init)
  echo "===== [$git] scan --mode agent --yes --cwd ws/$row"
  sp scan --mode agent --yes --cwd "$R/ws/$row" $API | tail -6
  echo "  [state] vendor copy: $(grep -c 0123456789ABCDEF $R/ws/vendor/hex/src/lib.rs) (2=patched); registry copy: $(grep -c 0123456789ABCDEF $CARGO_HOME/registry/src/*/hex-0.4.3/src/lib.rs 2>/dev/null) (2=patched); .socket at: $(cd $R/ws && find . -name .socket -maxdepth 3 | tr '\n' ' ')"
  (cd $R/ws && cargo build --offline --locked 2>&1 | tail -1; echo "  app prints $(./target/debug/app)")
  echo "== apply --check --cwd ws/$row"; sp apply --check --offline --cwd "$R/ws/$row" | tail -3
  echo "== vex --cwd ws/$row"; sp vex --offline --product pkg:generic/ws --cwd "$R/ws/$row" --output "$R/vex.json" | tail -3
  python3 - "$R/vex.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1])); print("  statements:", [(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])
except Exception as e: print("  no document:", type(e).__name__)
PY
done; done
kill $APIPID
