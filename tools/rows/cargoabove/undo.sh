#!/bin/bash
# undo.sh <cli> <work> <repo-checkout> [command ...]: the undo of a hosted Cargo pin below a cargo config above
# the repository root (#3042's "not run" line). The fixture of rows.sh as a committed `git init` checkout at
# <work>/<above>-<n>/outer/repo, with no config above and with an unrelated one; per row one command
# (default: list, rollback, remove, repair, scan-hosted, scan-agent, apply; also rollback-online and
# remove-online, which ask crates.io for the upstream entry), then what it left: the exit status, the
# files git reports changed, whether Cargo.lock and .cargo/config.toml still name the Socket registry, and
# the first lines printed. <work> must not exist.
SP=$(realpath "$1"); W=$(realpath -m "$2"); REPO=$(realpath "$3"); HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18614}; shift 3
CMDS=${*:-list rollback remove repair scan-hosted scan-agent apply}
mkdir "$W" || exit 1; printf 'pub fn f() {}\n' > "$W/before.rs"; printf 'pub fn f() {}\n// patched\n' > "$W/after.rs"
python3 "$HERE/viewapi.py" $PORT "$W/api.log" pkg:cargo/serde@1.0.190 55555555-5555-5555-5555-555555555555 src/lib.rs "$W/before.rs" "$W/after.rs" & API=$!; sleep 1
trap 'kill $API 2>/dev/null' EXIT
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
A="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
for above in none unrelated; do for cmd in $CMDS; do
  R=$W/$above-$cmd; mkdir -p "$R/outer/repo/src" "$R/home"; P=$R/outer/repo
  cp -r "$REPO/crates/socket-patch-core/tests/fixtures/redirect/cargo/cargo/basic/expected/." "$P/"; echo 'fn main() {}' > "$P/src/main.rs"
  git init -q "$P"; git -C "$P" add -A; git -C "$P" -c user.name=t -c user.email=t@example.invalid commit -qm fixture
  export HOME=$R/home CARGO_HOME=$R/home/.cargo
  [ $above = unrelated ] && { mkdir -p "$R/outer/.cargo"; printf '[build]\njobs = 2\n' > "$R/outer/.cargo/config.toml"; }
  case $cmd in
    list) set -- list ;; rollback) set -- rollback --offline ;; remove) set -- remove pkg:cargo/serde@1.0.190 --offline ;;
    repair) set -- repair --offline ;; scan-hosted) set -- scan --mode hosted --yes $A ;; scan-agent) set -- scan --mode agent --yes $A ;;
    apply) set -- apply --offline ;; rollback-online) set -- rollback $A ;; remove-online) set -- remove pkg:cargo/serde@1.0.190 $A ;; esac
  (cd "$P" && "$SP" "$@" > "$R/out.txt" 2>&1); rc=$?
  changed=$(git -C "$P" status --porcelain | tr '\n' ' ')
  lock=$(grep -c 'patch.socket.dev' "$P/Cargo.lock"); cfg=$(grep -c 'patch.socket.dev' "$P/.cargo/config.toml" 2>/dev/null || echo gone)
  printf '[above: %-9s %-11s] exit %s | changed: %s| lock lines naming the registry: %s, config lines: %s\n    %s\n' "$above" "$cmd" "$rc" "${changed:-nothing }" "$lock" "$cfg" \
    "$(grep -v 'api-token\|Got: tok' "$R/out.txt" | grep -v '^$' | head -4 | cut -c1-260 | sed 's/^/    /' | tr '\n' '~' | sed 's/~/\n    /g')"
done; done
