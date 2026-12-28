#!/bin/bash
# gemrow.sh <work-dir> <cli> <registry|same|changed|path|pathchanged>: agent
# mode over a gem the project takes from a git fork (or a `path:`) that keeps
# the rubygems.org release's name and version (colorize 0.8.1). `same`: the
# fork holds the published bytes; `changed`: one line more in the patched
# file; `registry`: the control, the gem from rubygems.org. Bundler installs
# into vendor/bundle; a git gem sits in <home>/bundler/gems/<name>-<sha>.
# PORT (default 8651). Refuses a work directory that exists. Needs rubygems.org.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8651}; PURL=pkg:gem/colorize@0.8.1; UUID=a4444444-4444-4444-8444-444444444444; KEY=lib/colorize.rb
cd "$W"; export HOME="$W/home"; mkdir -p "$HOME"; unset BUNDLE_APP_CONFIG GEM_HOME GEM_PATH BUNDLE_PATH BUNDLE_GEMFILE RUBYOPT
gem fetch colorize -v 0.8.1 >/dev/null 2>&1 && gem unpack colorize-0.8.1.gem >/dev/null 2>&1 && mv colorize-0.8.1 pub
cp pub/$KEY before.rb; { cat before.rb; printf '\n# socket-patched\nSOCKET_PATCHED = true\n'; } > after.rb
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID $KEY "$W/before.rb" "$W/after.rb" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkfork() { mkdir -p "$1" && cp -a pub/. "$1"/ && gem specification colorize-0.8.1.gem --ruby > "$1"/colorize.gemspec
  case $SHAPE in changed|pathchanged) printf '\n# the fork: one line more\n' >> "$1"/$KEY ;; esac; }
mkdir proj && cd proj && git init -q .
case $SHAPE in
  registry) printf 'source "https://rubygems.org"\ngem "colorize", "0.8.1"\n' > Gemfile ;;
  same|changed) (cd "$W" && mkfork fork && cd fork && git init -q . && git config user.email a@b.c && git config user.name a && git add -A && git commit -qm fork && git tag v0.8.1)
     printf 'source "https://rubygems.org"\ngem "colorize", git: "file://%s/fork", tag: "v0.8.1"\n' "$W" > Gemfile ;;
  path|pathchanged) (cd "$W" && mkfork proj/third_party/colorize)
     printf 'source "https://rubygems.org"\ngem "colorize", path: "third_party/colorize"\n' > Gemfile ;;
esac
bundle config set --local path vendor/bundle >/dev/null 2>&1
bundle install >"$W/inst.log" 2>&1; echo "install: exit=$?"
echo "lock: $(grep -B1 -A6 '^GIT\|^PATH\|^GEM' Gemfile.lock | tr '\n' ' ' | tr -s ' ' | sed "s|$W|<W>|g" | cut -c1-330)"
f=$(bundle exec ruby -e 'require "colorize"; puts $LOADED_FEATURES.grep(/lib\/colorize\.rb$/).first' 2>/dev/null)
echo "the file Bundler loads: $(printf '%s' "$f" | sed "s|$W|<W>|g")"
state() { if cmp -s "$f" "$W/after.rb"; then echo patched; elif cmp -s "$f" "$W/before.rb"; then echo published; else echo "own bytes"; fi; }
loads() { bundle exec ruby -e 'require "colorize"; puts(defined?(SOCKET_PATCHED) ? "the patch" : "no patch")' 2>&1 | tail -1; }
printf 'vendor/bundle/\n.bundle/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
row() { label=$1; shift; out=$(sp "$@"); code=$?; echo "$label: exit=$code file=[$(state)] app loads=[$(loads)] $(printf '%s\n' "$out" | grep -m3 -i 'error\|warning\|skip\|mismatch\|does not match\|reinstall\|not installed\|in sync\|not_affected\|applied\|patched\|no packages' | sed "s|$W|<W>|g" | tr '\n' '|' | cut -c1-420)"; printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
row "scan --mode agent --yes" scan --mode agent --yes
echo "record: $(python3 -c 'import json,sys; m=json.load(open(".socket/manifest.json")); print(list(m.get("patches",{}).keys()))' 2>&1 | tail -1)"
row "apply" apply
row "apply --check" apply --check
row "vex" vex --product pkg:generic/app@1.0.0 --output "$W/vex.json"
[ -f "$W/vex.json" ] && echo "vex doc: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex.json" 2>&1 | cut -c1-300)"
echo "tracked files after the run: $(git status --short | tr '\n' ' ' | cut -c1-200)"
[ -d "$W/fork" ] && echo "bundle install after the run: $(bundle install 2>&1 | tail -1 | cut -c1-160); app loads=[$(loads)]"
row "rollback --yes" rollback --yes
row "scan --mode vendored --yes" scan --mode vendored --yes
row "scan --mode hosted --yes" scan --mode hosted --yes
echo "tracked files at the end: $(git status --short | tr '\n' ' ' | cut -c1-200)"
