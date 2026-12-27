#!/bin/bash
# rows.sh <cli> <repo> <work dir>: a nested Bundler project that vendored
# rack while its Gemfile stood alone, then moved to `eval_gemfile` of the
# root Gemfile and kept its managed block. Real Bundler; vendoring goes
# through ../undofail/drive.sh (build tests/scratch_drive.rs first).
BIN=$1; REPO=$2; D=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
R=$D/root; P=$R/services/api; mkdir -p "$P" && cd "$R" && git init -q . || exit 1
for dir in "$R" "$P"; do
  cd "$dir" && printf 'source "https://rubygems.org"\n\ngem "rack-test"\n' > Gemfile
  bundle config set --local path vendor/bundle >/dev/null && bundle install 2>&1 | tail -1
done
RACK=$(ls -d "$P"/vendor/bundle/ruby/*/gems/rack-[0-9]*); V=${RACK##*/rack-}
python3 "$HERE/../stage.py" "$P" "11111111-1111-4111-8111-111111111111=pkg:gem/rack@$V=lib/rack.rb=$RACK/lib/rack.rb=\\n# patched\\n"
bash "$HERE/../undofail/drive.sh" "$REPO" "$P" "" "vendor|--cwd|$P" | sed -n 1,3p
cd "$P" && bundle install 2>&1 | tail -1
{ echo 'eval_gemfile "../../Gemfile"'; sed -n '/>>> socket-patch/,/<<< socket-patch/p' Gemfile; } > Gemfile.new && mv Gemfile.new Gemfile
bundle install 2>&1 | tail -1
for flags in "" "--silent" "--json"; do
  "$BIN" vendor --check $flags >"$D/out" 2>"$D/err"
  echo "== vendor --check $flags: exit $? stdout $(wc -c <"$D/out") bytes stderr $(wc -c <"$D/err") bytes"; head -c 200 "$D/err"; echo
done
echo "== vendor --silent"; bash "$HERE/../undofail/drive.sh" "$REPO" "$P" "" "vendor|--silent|--cwd|$P"
cp -a "$R" "$D/root.before-remedy"
echo "== the remedy: rollback here, vendor in the root, bundle install here"
"$BIN" rollback "pkg:gem/rack@$V" --yes; echo "  exit $?"; cat Gemfile
mkdir -p "$R/.socket/blobs" && cp "$D/root.before-remedy/services/api/.socket/manifest.json" "$R/.socket/" && cp "$D/root.before-remedy/services/api/.socket/blobs/"* "$R/.socket/blobs/"
bash "$HERE/../undofail/drive.sh" "$REPO" "$R" "" "vendor|--cwd|$R" | sed -n 1,3p
cd "$R" && bundle install 2>&1 | tail -1
cd "$P" && bundle install 2>&1 | tail -1 && BUNDLE_FROZEN=true bundle install 2>&1 | tail -1
bundle exec ruby -e 'require "rack"; puts $LOADED_FEATURES.grep(/rack\.rb$/)'
"$BIN" vendor --check; echo "  nested check exit $?"
echo "== the undo in the root"; cd "$R" && "$BIN" vendor --revert; echo "  exit $?"
cd "$P" && BUNDLE_FROZEN=true bundle install 2>&1 | tail -3
