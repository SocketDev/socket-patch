#!/bin/bash
# row.sh <work-dir> <cli> <layout>: an agent-mode gem patch in a project whose
# vendor/bundle holds the gem while Bundler's settings name another home.
# Layouts: unset (the path setting removed), nodir (control: no vendor/bundle),
# system (control, #915: path.system true), path (control: path = vendor/bundle),
# noconfig (.bundle/ deleted), appconfig (BUNDLE_APP_CONFIG names another
# directory, as the official Ruby image sets it), envpath (control: BUNDLE_PATH
# names a third home). Needs ruby, bundler, rubygems.org and tools/rows/stage.py
# beside this directory. GEM_HOME is a directory of the row's own.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; L=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export GEM_HOME=$W/gemhome-$L; mkdir -p "$GEM_HOME"
P=$W/$L; rm -rf "$P" "$GEM_HOME"; mkdir -p "$P" "$GEM_HOME"; cd "$P"; git init -q .
printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile
q() { "$@" >/dev/null 2>&1; }
q bundle config set --local path vendor/bundle; q bundle install          # the earlier setup
case $L in
  unset)     q bundle config unset --local path; q bundle install ;;
  nodir)     q bundle config unset --local path; rm -rf vendor; q bundle install ;;
  system)    q bundle config unset --local path; q bundle config set --local path.system true; q bundle install ;;
  path)      : ;;
  noconfig)  rm -rf .bundle; q bundle install ;;
  appconfig) export BUNDLE_APP_CONFIG=$W/appconfig-$L; mkdir -p "$BUNDLE_APP_CONFIG"; q bundle install ;;
  envpath)   q bundle config unset --local path; export BUNDLE_PATH=$W/envpath-$L; q bundle install ;;
esac
loaded=$(bundle exec ruby -e 'puts Gem.loaded_specs["rack"].full_gem_path')
python3 "$HERE/../stage.py" "$P" "eeeeeeee-0000-4000-8000-000000000002=pkg:gem/rack@3.2.9=package/lib/rack/version.rb=$loaded/lib/rack/version.rb=\n# SOCKET_PATCHED\n" >/dev/null
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
a=$(sp apply --offline 2>&1); ac=$?
c=$(sp apply --check 2>&1); cc=$?
v=$(sp vex --product pkg:generic/app@1 -O - 2>/dev/null); vc=$?
status=$(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')
run=$(bundle exec ruby -e 'require "rack"; f=$LOADED_FEATURES.grep(/rack\/version\.rb$/).first; puts File.read(f).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched"')
copies=$(for f in $(find "$W" -path "*$L*" -name version.rb -path '*rack-3.2.9/lib/rack/*' | sort); do printf '%s=%s ' "$(echo "${f#$W/}" | sed 's|/gems/rack-3.2.9/lib/rack/version.rb||')" "$(grep -c '^# SOCKET_PATCHED' "$f")"; done)
echo "$L: Bundler loads ${loaded#$W/}"
echo "  apply: exit=$ac $(printf '%s\n' "$a" | grep -m1 'Summary\|Error' | cut -c1-110)"
echo "  apply --check: exit=$cc $(printf '%s\n' "$c" | grep -m1 'sync\|SYNC' | cut -c1-110)"
echo "  vex: exit=$vc $status"
echo "  bundle exec ruby runs: $run    patched copies: $copies"
