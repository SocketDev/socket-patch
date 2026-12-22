#!/bin/bash
# lockcall.sh <cli> <work-dir> <source-url> <service-url> [row ...]: Bundler
# 4's `lockfile "custom.lock"` call, where the manifest makes it. Bundler
# then reads and writes custom.lock; a Gemfile.lock from before the call was
# added stays beside it, unread. Rows:
#   none           no call (the control: Gemfile.lock is the lock)
#   in-gemfile     the call in the Gemfile
#   literal-load   the call in a file loaded with eval_gemfile "Gemfile.settings"
#   computed-load  the call in a file loaded with eval_gemfile File.join(__dir__, "Gemfile.settings")
#   interp-load    … with eval_gemfile "#{__dir__}/Gemfile.settings"
#   expand-load    … with eval_gemfile File.expand_path("Gemfile.settings", __dir__)
#   computed-only  as computed-load, the loaded file holding no call (the control for the load itself)
# Per row: the hosted scan, what it wrote, then Bundler: a frozen install and
# what the app loads. MODE=vendored runs the vendored scan; ROW_NOSTALE=1
# removes the Gemfile.lock from before the call.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; URL=$4; shift 4
GEM=${GEM:-demoplat}; VER=${VER:-1.0.0}; MODE=${MODE:-hosted}
[ $# -gt 0 ] || set -- none in-gemfile literal-load computed-load interp-load expand-load computed-only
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
  printf 'source "%s"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile
  q bundle config set --local path vendor/bundle
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle lock >/dev/null 2>&1    # Gemfile.lock, from before the call
  q bundle config set --local force_ruby_platform true
  case "$spec" in
    none) ;;
    in-gemfile) printf 'source "%s"\nlockfile "custom.lock"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    literal-load) printf 'source "%s"\neval_gemfile "Gemfile.settings"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    computed-load|computed-only) printf 'source "%s"\neval_gemfile File.join(__dir__, "Gemfile.settings")\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    interp-load) printf 'source "%s"\neval_gemfile "#{__dir__}/Gemfile.settings"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    expand-load) printf 'source "%s"\neval_gemfile File.expand_path("Gemfile.settings", __dir__)\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
  esac
  case "$spec" in *-load) printf 'lockfile "custom.lock"\n' > Gemfile.settings;; computed-only) printf '# shared settings\n' > Gemfile.settings;; esac
  bundle install > install0.out 2>&1; ic=$?
  # ROW_NOSTALE=1: no Gemfile.lock is left from before the call.
  if [ -n "${ROW_NOSTALE:-}" ]; then case "$spec" in *-load|in-gemfile) rm -f Gemfile.lock;; esac; fi
  locks=$(ls ./*.lock 2>/dev/null | tr '\n' ' ')
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1; git tag base
  sp() { env SOCKET_RUBYGEMS_URL="$SRC" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
  loaded() { ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts File.basename(d) + ": " + (File.read(File.join(d, "lib/#{g}.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "upstream")' 2>&1 | tail -1 | cut -c1-110; }
  reads=$(ruby -rbundler -e 'd = Bundler::Dsl.evaluate("Gemfile", nil, {}); puts(d.lockfile ? File.basename(d.lockfile.to_s) : "Gemfile.lock (no call)")' 2>&1 | tail -1 | cut -c1-80)
  echo "== [$spec] first install exit $ic | locks: $locks| Bundler's lock: $reads"
  out=$(sp scan --mode "$MODE" --yes --json $SVC 2>scan.err); sc=$?; printf '%s\n' "$out" > scan.json
  echo "  scan --mode $MODE --yes: exit=$sc $(summary scan.json)"
  echo "  the scan changed: $(git status --porcelain | grep -v 'scan\.\(json\|err\)\|install0.out' | tr '\n' ';' | cut -c1-200)"
  git diff base -- Gemfile Gemfile.lock custom.lock 2>/dev/null | grep '^[+-][^+-]' | cut -c1-150 | sed 's/^/    /'
  f=$(BUNDLE_FROZEN=true bundle install 2>&1); fc=$?; echo "  frozen install: exit=$fc $(printf '%s\n' "$f" | grep -i 'frozen\|deployment\|error\|could not\|complete\|changed' | head -2 | tr '\n' ';' | cut -c1-200)"
  b=$(bundle install 2>&1); bc=$?; echo "  bundle install: exit=$bc $(printf '%s\n' "$b" | grep -i "$GEM \|error\|could not" | tr '\n' ';' | cut -c1-160) | Bundler loads $(loaded)"
  echo "  after Bundler ran: $(git status --porcelain | grep -v 'scan\.\(json\|err\)\|install0.out' | tr '\n' ';' | cut -c1-200)"
done
