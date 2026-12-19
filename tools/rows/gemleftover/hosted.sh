#!/bin/bash
# hosted.sh <work-dir> <cli> <url> <layout>: a hosted scan of the same project
# (layouts unset, nodir, path: see row.sh; other: path = vendor/gems) against the repository's gem
# stand-in for rack 3.2.9 (../wrapgem/svc.rb prints <url>), then Bundler's
# frozen install, the build the app loads, and `vex`.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; URL=$3; L=$4
export GEM_HOME=$W/gemhome-$L BUNDLE_USER_HOME=$W/bhome-$L; unset BUNDLE_APP_CONFIG
P=$W/$L; rm -rf "$P" "$GEM_HOME" "$BUNDLE_USER_HOME"; mkdir -p "$P" "$GEM_HOME" "$BUNDLE_USER_HOME"; cd "$P"; git init -q .
printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile
q() { "$@" >/dev/null 2>&1; }
q bundle config set --local path vendor/bundle; q bundle install
case $L in
  unset) q bundle config unset --local path; q bundle install ;;
  nodir) q bundle config unset --local path; rm -rf vendor; q bundle install ;;
  path)  : ;;
  other) q bundle config set --local path vendor/gems; rm -rf vendor/bundle; q bundle install ;;
esac
git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
loaded() { bundle exec ruby -e 'require "rack"; s=Gem.loaded_specs["rack"]; f=File.join(s.full_gem_path,"lib/rack.rb"); puts "#{s.full_gem_path.sub(ENV["W"]+"/","")}: #{File.read(f).include?("socket-patched") ? "PATCHED" : "upstream"}"' 2>&1 | tail -1; }
export W
echo "== $L: before the scan Bundler loads $(loaded)"
out=$(sp scan --mode hosted --yes $SVC 2>&1); echo "  scan --mode hosted --yes: exit=$?"; printf '%s\n' "$out" | grep -v '^$' | cut -c1-330 | sed 's/^/    /' | head -14
f=$(BUNDLE_FROZEN=true bundle install 2>&1); echo "  BUNDLE_FROZEN=true bundle install: exit=$? $(printf '%s\n' "$f" | tail -1 | cut -c1-120)"
echo "  Bundler loads $(loaded)"
v=$(sp vex --product pkg:generic/app@1 -O - $SVC 2>$W/vex-$L.err); vc=$?
echo "  vex: exit=$vc $(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")') $(grep -m1 -i 'warning\|error' $W/vex-$L.err | cut -c1-260)"
out=$(sp scan --mode hosted --yes $SVC 2>&1); echo "  rescan: exit=$? $(printf '%s\n' "$out" | grep -v '^$' | tail -2 | cut -c1-260 | tr '\n' ' ')"
