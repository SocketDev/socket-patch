#!/bin/bash
# rows.sh <work-dir> <cli> <repo> <tools/rows>
# A Bundler mirror of rubygems.org set at the user level, and the hosted gem undo.
#  1. Real Bundler locks one gem with no mirror, then with `mirror.https://rubygems.org` in the
#     user's Bundler config (a loopback mirror, revproxy.py): are the two locks the same?
#  2. The repository's hosted gem fixture (`redirect/gem/bundler/basic`: `input/` committed,
#     `expected/` over it), `rollback`: with the registry in reach; behind a dead proxy (only
#     loopback answers); behind it with SOCKET_RUBYGEMS_URL naming a loopback compact index
#     (../wrapgem/gemreg.py over the fixture's own lock).
# A fresh <work-dir> per run (nothing is deleted). Needs ruby, bundler, rubygems.org.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; ROWS=$4; HERE=$(cd "$(dirname "$0")" && pwd)
[ -e "$W/used" ] && { echo "use a fresh work dir"; exit 2; }; touch "$W/used"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
PIDS=""; trap 'for p in $PIDS; do kill $p 2>/dev/null; done' EXIT
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
echo "== 1. what a user-level Bundler mirror leaves in the lock ($(bundle --version))"
MP=$(port); python3 "$HERE/revproxy.py" $MP "$W/mirror.log" & PIDS="$PIDS $!"; sleep 0.5
for row in plain mirror; do
  D=$W/lock-$row; mkdir -p "$D/app" "$D/home" "$D/gemhome"; cd "$D/app"
  printf 'source "https://rubygems.org"\ngem "rainbow", "3.1.1"\n' > Gemfile
  if [ $row = mirror ]; then (HOME=$D/home BUNDLE_USER_HOME=$D/home/.bundle bundle config set --global mirror.https://rubygems.org http://127.0.0.1:$MP >/dev/null 2>&1); fi
  (HOME=$D/home BUNDLE_USER_HOME=$D/home/.bundle GEM_HOME=$D/gemhome bundle install > "$D/install.txt" 2>&1; echo "  $row: bundle install exit $?; the mirror was asked $(wc -l < "$W/mirror.log" 2>/dev/null || echo 0) times so far")
  [ $row = mirror ] && echo "    the user's Bundler config: $(grep -i mirror "$D/home/.bundle/config" | tr -s ' ' | head -1)"
done
if cmp -s "$W/lock-plain/app/Gemfile.lock" "$W/lock-mirror/app/Gemfile.lock"; then echo "  the two Gemfile.lock files are byte for byte the same; remote: $(grep 'remote:' "$W/lock-mirror/app/Gemfile.lock" | tr -s ' ')"; else echo "  the locks differ:"; diff "$W/lock-plain/app/Gemfile.lock" "$W/lock-mirror/app/Gemfile.lock" | head -8; fi
echo "== 2. the hosted undo of the fixture's pin"
FX=$REPO/crates/socket-patch-core/tests/fixtures/redirect/gem/bundler/basic
RP=$(port); python3 "$ROWS/wrapgem/gemreg.py" $RP "$FX/input/Gemfile.lock" > "$W/gemreg.log" 2>&1 & PIDS="$PIDS $!"; sleep 0.5
row() { # row <name> <env...>
  local name=$1; shift; local D=$W/undo-$name; mkdir -p "$D"; cp -a "$FX/input/." "$D/"; cd "$D"
  git init -q . && git add -A && git -c user.name=r -c user.email=r@example.invalid commit -qm input
  cp -a "$FX/expected/." "$D/"
  env "$@" "$BIN" rollback --yes --json > "$D.json" 2> "$D.err"; local rc=$?
  echo "  $name: rollback exit $rc  $(python3 -c 'import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print("(no JSON)"); sys.exit()
print(e.get("status"), {k:v for k,v in (e.get("summary") or {}).items() if v})
for v in e.get("events",[]):
    if v.get("error") or v.get("errorCode"): print("      ", v.get("action"), v.get("errorCode"), (v.get("error") or "")[:700])
if e.get("error"): print("       error", str(e.get("error"))[:500])' "$D.json")"
  echo "      Gemfile against input: $(cmp -s Gemfile "$FX/input/Gemfile" && echo same || echo differs); Gemfile.lock: $(cmp -s Gemfile.lock "$FX/input/Gemfile.lock" && echo same || (diff Gemfile.lock "$FX/input/Gemfile.lock" | grep -c '^[<>]' | sed 's/$/ lines differ/'))"
}
row reach
row closed HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 NO_PROXY= no_proxy=
row variable HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 NO_PROXY= no_proxy= SOCKET_RUBYGEMS_URL=http://127.0.0.1:$RP
echo "      the stand-in index was asked: $(tr '\n' ' ' < "$W/gemreg.log")"
