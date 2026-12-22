#!/bin/bash
# computed.sh <cli> <work-dir> <source-url> <service-url> [row ...]: what the
# other readers of `eval_gemfile` do with a load whose path is computed from
# the manifest's own directory (`File.join(__dir__, "…")`), beside the same
# load by a literal path. Rows:
#   decl-literal   the Gemfile declares `wrapper` and loads Gemfile.extra,
#                  which declares the patched gem (a direct dependency)
#   decl-computed  the same, loaded with File.join(__dir__, "Gemfile.extra")
#   next-literal   a dual boot: Gemfile.next is `eval_gemfile "Gemfile"`,
#                  with a Gemfile.next.lock
#   next-computed  the same, Gemfile.next is
#                  `eval_gemfile File.expand_path("Gemfile", __dir__)`
# Per row: the hosted scan (MODE=vendored: the vendored one), what it wrote,
# a frozen install, and for a dual boot the frozen install of the other lock.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; URL=$4; shift 4
GEM=${GEM:-demoplat}; VER=${VER:-1.0.0}; MODE=${MODE:-hosted}
[ $# -gt 0 ] || set -- decl-literal decl-computed next-literal next-computed
q() { "$@" >/dev/null 2>&1; }
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
summary() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print("no envelope"); sys.exit()
ev=[(v.get("action"), v.get("purl","").split("/")[-1]) for v in e.get("events",[])]
print("status", e.get("status"), "| events", ev, "| warnings", [w.get("code") for w in e.get("warnings",[])])
PY
}
n=0
for spec in "$@"; do
  n=$((n+1)); P="$W/p$n-$spec"; mkdir "$P" || { echo "[$spec] $P exists"; continue; }
  export HOME="$W/home$n" GEM_HOME="$W/gemhome$n" BUNDLE_USER_HOME="$W/bhome$n"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME"; cd "$P"; git init -q .
  unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE BUNDLE_LOCKFILE BUNDLER_VERSION BUNDLE_FROZEN BUNDLE_DEPLOYMENT
  case "$spec" in
    decl-literal) printf 'source "%s"\ngem "wrapper", "1.0.0"\neval_gemfile "Gemfile.extra"\n' "$SRC" > Gemfile; printf 'gem "%s", "%s"\n' "$GEM" "$VER" > Gemfile.extra;;
    decl-computed) printf 'source "%s"\ngem "wrapper", "1.0.0"\neval_gemfile File.join(__dir__, "Gemfile.extra")\n' "$SRC" > Gemfile; printf 'gem "%s", "%s"\n' "$GEM" "$VER" > Gemfile.extra;;
    next-literal) printf 'source "%s"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile; printf 'eval_gemfile "Gemfile"\n' > Gemfile.next;;
    next-computed) printf 'source "%s"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile; printf 'eval_gemfile File.expand_path("Gemfile", __dir__)\n' > Gemfile.next;;
  esac
  q bundle config set --local path vendor/bundle; q bundle config set --local force_ruby_platform true
  bundle install > install0.out 2>&1; ic=$?
  [ -f Gemfile.next ] && { BUNDLE_GEMFILE=Gemfile.next bundle install > install1.out 2>&1; ic="$ic,$?"; }
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1; git tag base
  sp() { env SOCKET_RUBYGEMS_URL="$SRC" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
  echo "== [$spec] first install exit $ic | locks: $(ls ./*.lock 2>/dev/null | tr '\n' ' ')"
  out=$(sp scan --mode "$MODE" --yes --json $SVC 2>scan.err); sc=$?; printf '%s\n' "$out" > scan.json
  echo "  scan --mode $MODE --yes: exit=$sc $(summary scan.json)"
  echo "  the scan changed: $(git status --porcelain | grep -v 'scan\.\(json\|err\)\|install[01].out\|vendor/bundle' | tr '\n' ';' | cut -c1-200)"
  git diff base -- Gemfile Gemfile.extra Gemfile.next | grep '^[+-][^+-]' | cut -c1-150 | sed 's/^/    /'
  f=$(BUNDLE_FROZEN=true bundle install 2>&1); fc=$?; echo "  frozen install: exit=$fc $(printf '%s\n' "$f" | grep -i 'frozen\|error\|could not\|complete\|changed\|twice' | head -2 | tr '\n' ';' | cut -c1-200)"
  if [ -f Gemfile.next ]; then f=$(BUNDLE_GEMFILE=Gemfile.next BUNDLE_FROZEN=true bundle install 2>&1); fc=$?; echo "  frozen install of Gemfile.next: exit=$fc $(printf '%s\n' "$f" | grep -i 'frozen\|error\|could not\|complete\|changed' | head -2 | tr '\n' ';' | cut -c1-200)"; fi
done
