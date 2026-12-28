#!/bin/bash
# rows.sh <work-dir> <cli> <both|stale|staleonly>: agent mode over a
# `vendor/bundle` that holds the tree of another Ruby beside the running
# one's (what a Ruby upgrade leaves: ruby/3.2.0 beside ruby/3.3.0). The other
# tree is a copy of the one this Ruby's Bundler wrote (a pure-Ruby gem,
# colorize; no second Ruby is installed here).
#   both:      both trees hold colorize 0.8.1 (the patched release).
#   stale:     the old tree holds 0.8.1, the lock and the running tree 1.1.0.
#   staleonly: `stale`, with the old tree's gemspec deleted (a half-removed tree).
# PORT (default 8661). Refuses a work directory that exists. Needs rubygems.org.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8661}; PURL=pkg:gem/colorize@0.8.1; UUID=a4444444-4444-4444-8444-444444444444; KEY=lib/colorize.rb
cd "$W"; export HOME="$W/home"; mkdir -p "$HOME"; unset BUNDLE_APP_CONFIG GEM_HOME GEM_PATH BUNDLE_PATH BUNDLE_GEMFILE RUBYOPT
gem fetch colorize -v 0.8.1 >/dev/null 2>&1 && gem unpack colorize-0.8.1.gem >/dev/null 2>&1 && mv colorize-0.8.1 pub
cp pub/$KEY before.rb; { cat before.rb; printf '\n# socket-patched\nSOCKET_PATCHED = true\n'; } > after.rb
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID $KEY "$W/before.rb" "$W/after.rb" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir proj && cd proj && git init -q .
printf 'source "https://rubygems.org"\ngem "colorize", "0.8.1"\n' > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1
bundle install >"$W/inst.log" 2>&1; echo "install (0.8.1): exit=$?"
ABI=$(ls vendor/bundle/ruby | head -1); OLD=3.2.0; [ "$ABI" = "$OLD" ] && OLD=3.1.0
cp -a vendor/bundle/ruby/$ABI vendor/bundle/ruby/$OLD
case $SHAPE in stale|staleonly)
  printf 'source "https://rubygems.org"\ngem "colorize", "1.1.0"\n' > Gemfile
  bundle install >"$W/inst2.log" 2>&1; echo "install (1.1.0, what the upgrade's bundle install does): exit=$?"
  # Bundler keeps the old release in the running tree until `bundle clean`; a fresh tree has only 1.1.0.
  rm -rf vendor/bundle/ruby/$ABI/gems/colorize-0.8.1 vendor/bundle/ruby/$ABI/specifications/colorize-0.8.1.gemspec vendor/bundle/ruby/$ABI/cache/colorize-0.8.1.gem
  [ "$SHAPE" = staleonly ] && rm -f vendor/bundle/ruby/$OLD/specifications/colorize-0.8.1.gemspec ;;
esac
echo "trees: $(cd vendor/bundle/ruby && for d in *; do echo -n "$d: $(ls $d/gems | tr '\n' ' ')(specs: $(ls $d/specifications | tr '\n' ' ')); "; done)"
echo "lock: $(grep -A2 'specs:' Gemfile.lock | tr '\n' ' ' | tr -s ' ')"
f=$(bundle exec ruby -e 'require "colorize"; puts $LOADED_FEATURES.grep(/lib\/colorize\.rb$/).first' 2>/dev/null)
echo "the file Bundler loads: $(printf '%s' "$f" | sed "s|$W/proj/||")"
st() { if cmp -s "$1" "$W/after.rb"; then echo patched; elif cmp -s "$1" "$W/before.rb"; then echo published; else echo other; fi; }
copies() { for c in vendor/bundle/ruby/*/gems/colorize-*/lib/colorize.rb; do echo -n "$(echo $c | cut -d/ -f4,6): $(st $c); "; done; }
loads() { bundle exec ruby -e 'require "colorize"; puts(defined?(SOCKET_PATCHED) ? "the patch" : "no patch")' 2>&1 | tail -1; }
printf 'vendor/bundle/\n.bundle/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
row() { label=$1; shift; out=$(sp "$@"); code=$?; echo "$label: exit=$code copies=[$(copies)] app loads=[$(loads)]"; printf '%s\n' "$out" | grep -i 'error\|warning\|skip\|mismatch\|not installed\|in sync\|applied\|patched\|no packages\|no patches\|found\|not found' | sed "s|$W|<W>|g" | cut -c1-330 | head -5 | sed 's/^/    /'; printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
row "scan --mode agent --yes" scan --mode agent --yes
echo "record: $(python3 -c 'import json,sys; m=json.load(open(".socket/manifest.json")); print(list(m.get("patches",{}).keys()))' 2>&1 | tail -1)"
row "apply --check" apply --check
row "vex" vex --product pkg:generic/app@1.0.0 --output "$W/vex.json"
[ -f "$W/vex.json" ] && echo "vex doc: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex.json" 2>&1 | cut -c1-300)"
row "rollback --yes" rollback --yes
