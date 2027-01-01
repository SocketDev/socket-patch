#!/bin/bash
# usage: symcargo.sh <new work dir> <cli> <port>
# #3157's "read, not run" line for Cargo: the JSON code of a vendored refusal when the root Cargo.toml is a
# link, beside a control. Real cargo and hex 0.4.3; ../cargovendor/cargoapi.py is started and stopped here.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; HERE=$(cd "$(dirname "$0")" && pwd); API_PY=${CARGOAPI:-$HERE/../cargovendor/cargoapi.py}
export CARGO_HOME=$W/home NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1; unset CARGO_TARGET_DIR
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
ev() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s' % (err.get('code') if isinstance(err,dict) else err)) if err else '')
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), 'cause=%s'%o.get('cause'), '|', (o.get('error') or o.get('reason') or '')[:120])
PY
}
row() { local f; f="$W/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_').json"
  ( cd "$2"; "$BIN" scan --mode vendored --yes --json $API > "$f" 2>"$f.err"; echo "$1: exit $?"; ev "$f"; echo "   changed: $(git -C "$2" status --short | tr '\n' ' ')" ) }
cd "$W" && cargo new -q --vcs none app && cd app || exit 1
printf 'hex = "=0.4.3"\n' >> Cargo.toml
echo 'fn main() { println!("{}", hex::encode([0xab])); }' > src/main.rs
cargo build 2>&1 | tail -1; rm -rf target
SRC=$(ls -d "$CARGO_HOME"/registry/src/*/hex-0.4.3)
sed 's/0123456789abcdef/0123456789ABCDEF/' "$SRC/src/lib.rs" > "$W/lib.patched.rs"; cp "$SRC/src/lib.rs" "$W/lib.before.rs"
python3 "$API_PY" "$PORT" "$W/api.log" pkg:cargo/hex@0.4.3 33333333-3333-4333-8333-333333333333 src/lib.rs "$W/lib.before.rs" "$W/lib.patched.rs" & APIPID=$!; sleep 1
printf 'target\n' > .gitignore
cp -a "$W/app" "$W/link"; ( cd "$W/link"; mkdir manifests; mv Cargo.toml manifests/Cargo.toml; ln -s manifests/Cargo.toml Cargo.toml; git init -q .; $G add -A; $G commit -qm base )
( cd "$W/app"; git init -q .; $G add -A; $G commit -qm base )
row "Cargo.toml a link" "$W/link"; row "Cargo.toml regular (control)" "$W/app"
kill $APIPID
