#!/bin/sh
# gemagent.sh <cli> <stage.py> <row>: inside a Ruby container, an agent record for rack in a Bundler project.
#   path    bundle config path vendor/bundle (the gems below the project)
#   system  no path, no GEM_HOME: the gems in Ruby's own gem directory
#   image   the docker image's own GEM_HOME (/usr/local/bundle)
# Prints: apply, whether the file `bundle exec ruby` loads is patched, apply --check, vex, rollback.
BIN=$1; STAGE=$2; row=$3; d=/tmp/row-$row; rm -rf $d; mkdir -p $d/app; cd $d/app; git init -q .
case $row in image) ;; *) unset GEM_HOME BUNDLE_APP_CONFIG;; esac
export BUNDLE_SILENCE_ROOT_WARNING=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
printf 'source "https://rubygems.org"\ngem "rack", "3.1.8"\n' > Gemfile
[ $row = path ] && bundle config set --local path vendor/bundle > /dev/null
bundle install > $d/install.log 2>&1 || { echo "[$row] bundle install failed"; tail -5 $d/install.log; exit 1; }
q='require "rack"; print $LOADED_FEATURES.grep(/rack\/version\.rb$/).first'
f=$(bundle exec ruby -e "$q" 2>&1 | tail -1)
[ -f "$f" ] || { echo "[$row] no file: $f"; exit 1; }
python3 $STAGE . "a0000000-1111-4111-8111-000000000000=pkg:gem/rack@3.1.8=lib/rack/version.rb=$f=\n# socket-patched\n" > /dev/null
$BIN apply --offline --cwd . > $d/apply.out 2>&1; ac=$?
after=$(bundle exec ruby -e "$q" 2>&1 | tail -1); st=registry; tail -1 "$after" | grep -q socket-patched && st=patched
$BIN apply --check --offline --cwd . > $d/check.out 2>&1; cc=$?
$BIN vex --offline --product pkg:generic/demo --output $d/vex.json --cwd . > $d/vex.out 2>&1; vc=$?
vs=$(python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open('$d/vex.json'))['statements']))" 2>/dev/null || echo 'no document')
$BIN rollback --offline --cwd . > $d/rollback.out 2>&1; rc=$?
back=registry; tail -1 "$after" | grep -q socket-patched && back=patched
echo "[$row] $(ruby -e 'print RUBY_VERSION') bundler $(bundle -v | tr -dc '0-9.') | apply exit $ac | bundle exec loads $after: $st | apply --check exit $cc | vex exit $vc $vs | rollback exit $rc, then: $back"
[ $ac = 0 ] || tail -4 $d/apply.out
