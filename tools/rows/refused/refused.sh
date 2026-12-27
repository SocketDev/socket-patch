#!/bin/bash
# refused.sh <cli> <work> <base project> <service url> <gem> <row>: a hosted
# gem pin whose undo is refused, then the refusal's remedy verbatim, then
# what Bundler loads. Rows: offline (rollback --offline), online (the
# control: the undo succeeds and refreshes the installed copy).
set -u
BIN=$1; W=$2; BASE=$3; URL=$4; GEM=$5; ROW=$6
export HOME=$W/home GEM_HOME=$W/gemhome BUNDLE_USER_HOME=$W/bhome; unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" 2>&1 | grep -v 'api-token does not look\|Got: fake'; return ${PIPESTATUS[0]}; }
loaded() { ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts File.read(File.join(d, "lib/#{g}.rb")).include?("socket-patched") ? "the PATCHED build" : "the upstream build"' 2>&1 | tail -1; }
P=$W/refused-$ROW; rm -rf "$P"; cp -a "$BASE" "$P"; cd "$P"
echo "\$ socket-patch scan --mode hosted --yes"; sp scan --mode hosted --yes $SVC | grep -E 'Switched|Replaced|Next steps|  [12]\.' | cut -c1-200; echo "   exit=$? | Bundler loads $(loaded)"
case "$ROW" in
offline)
  echo "\$ socket-patch rollback --offline --yes"; sp rollback --offline --yes $SVC | cut -c1-600; echo "   exit=${PIPESTATUS[0]}"
  echo "\$ git checkout -- Gemfile Gemfile.lock && bundle install"; git checkout -- Gemfile Gemfile.lock && bundle install 2>&1 | tail -2 | head -1; echo "   exit=$? | git status: $(git status --short | tr '\n' ';') | Bundler loads $(loaded)"
  echo "\$ BUNDLE_FROZEN=true bundle install"; BUNDLE_FROZEN=true bundle install 2>&1 | tail -2 | head -1
  echo "\$ socket-patch list"; sp list $SVC | head -3; echo "\$ socket-patch vex"; sp vex --product pkg:generic/app@1 -O - $SVC | tail -1 | cut -c1-200
  echo "\$ socket-patch apply --check"; sp apply --check $SVC | tail -1 | cut -c1-200; echo "   exit=${PIPESTATUS[0]}"
  echo "\$ socket-patch rollback --yes   (a second try, online)"; sp rollback --yes $SVC | tail -1 | cut -c1-200
  echo "\$ bundle pristine $GEM"; bundle pristine $GEM 2>&1 | tail -3 | cut -c1-300; echo "   exit=${PIPESTATUS[0]} | Bundler loads $(loaded)"
  ;;
online)
  echo "\$ socket-patch rollback --yes"; sp rollback --yes $SVC | cut -c1-400; echo "   exit=${PIPESTATUS[0]} | git status: $(git status --short | tr '\n' ';') | Bundler loads $(loaded)"
  ;;
esac
