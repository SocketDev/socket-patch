#!/bin/bash
# outside.sh <work-dir> <cli> <layout>: an agent-mode gem patch in a project
# whose .bundle/config names a path outside the project (refused as a write
# root, read for verification), while the gem home (GEM_HOME, the row's own
# directory) holds the same release. Layouts: outside (both hold rack 3.2.9),
# outside-alone (the gem home holds no rack), inside (control: path =
# vendor/gems inside the project, the gem home holds rack too).
# Needs ruby, bundler, rubygems.org and ../stage.py.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; L=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export GEM_HOME=$W/gemhome-$L BUNDLE_USER_HOME=$W/bhome-$L; unset BUNDLE_APP_CONFIG BUNDLE_PATH
P=$W/$L/app; mkdir -p "$P" "$GEM_HOME" "$BUNDLE_USER_HOME" || exit 1; cd "$P"; git init -q .
printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile
q() { "$@" >/dev/null 2>&1; }
case $L in
  outside|outside-alone) q bundle config set --local path ../bundle-out ;;
  inside)                q bundle config set --local path vendor/gems ;;
esac
q bundle install
[ "$L" = outside-alone ] || q gem install rack -v 3.2.9 --no-document
loaded=$(bundle exec ruby -e 'puts Gem.loaded_specs["rack"].full_gem_path')
python3 "$HERE/../stage.py" "$P" "eeeeeeee-0000-4000-8000-000000000002=pkg:gem/rack@3.2.9=package/lib/rack/version.rb=$loaded/lib/rack/version.rb=\n# SOCKET_PATCHED\n" >/dev/null
sp() { env HOME=$W/home-$L SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
mkdir -p "$W/home-$L"
a=$(sp apply --offline 2>&1); ac=$?; printf '%s\n' "$a" > "$W/$L/apply.out"
c=$(sp apply --check 2>&1); cc=$?; printf '%s\n' "$c" > "$W/$L/check.out"
v=$(sp vex --product pkg:generic/app@1 -O - 2>"$W/$L/vex.err"); vc=$?
status=$(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')
run=$(bundle exec ruby -e 'require "rack"; f=$LOADED_FEATURES.grep(/rack\/version\.rb$/).first; puts File.read(f).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched"')
copies=$(for f in $(find "$W/$L" "$GEM_HOME" -name version.rb -path '*rack-3.2.9/lib/rack/*' | sort); do printf '%s=%s ' "$(echo "${f#$W/}" | sed 's|/gems/rack-3.2.9/lib/rack/version.rb||')" "$(grep -c '^# SOCKET_PATCHED' "$f")"; done)
echo "$L: Bundler loads ${loaded#$W/}"
echo "  apply: exit=$ac $(printf '%s\n' "$a" | grep -m1 'Summary\|Error' | cut -c1-130)"
echo "  apply --check: exit=$cc $(printf '%s\n' "$c" | grep -m1 -i 'sync\|not installed\|Error' | cut -c1-130)"
echo "  vex: exit=$vc $status $(grep -m1 -oE '\((not_applied|package_not_found|hash_mismatch)\)' "$W/$L/vex.err")"
echo "  bundle exec ruby runs: $run    patched copies (1 = patched): $copies"
