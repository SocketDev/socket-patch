#!/bin/bash
# gemrow.sh <work-dir> <cli> <url> <hosted|vendored> <example|lib>: #3059's layout on Bundler. Two
# Bundler projects, each with its own Gemfile.lock; one takes the other as a path gem, so its lock
# records the other's gemspec dependencies (PATH … specs: mono (0.1.0) / rack (= 3.2.9)).
#   example: the root is the gem `mono` (Gemfile: `gemspec`); examples/basic has `gem "mono", path: "../.."`.
#   lib:     the root is an app with `gem "mono", path: "libs/mono"`; libs/mono is the gem, with a lock.
# Needs `ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb rack 3.2.9 <uuid> <dir> 'socket-patched 1'`
# running at <url>, and BUNDLE_USER_HOME / GEM_HOME pointing into a work directory.
W=$1; SP=$2; URL=$3; MODE=$4; LAYOUT=$5
export SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1; unset BUNDLE_APP_CONFIG
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
d=$W/$LAYOUT-$MODE; rm -rf $d $d.*; 
gemdir() { mkdir -p $1/lib; printf 'Gem::Specification.new do |s|\n  s.name = "mono"\n  s.version = "0.1.0"\n  s.summary = "mono"\n  s.authors = ["rows"]\n  s.files = ["lib/mono.rb"]\n  s.add_dependency "rack", "3.2.9"\nend\n' > $1/mono.gemspec
  printf 'require "rack"\nmodule Mono; end\n' > $1/lib/mono.rb; printf 'source "https://rubygems.org"\n\ngemspec\n' > $1/Gemfile; }
case $LAYOUT in
  example) A=. ; B=examples/basic; gemdir $d; mkdir -p $d/$B; printf 'source "https://rubygems.org"\n\ngem "mono", path: "../.."\n' > $d/$B/Gemfile ;;
  lib)     A=libs/mono; B=. ; gemdir $d/$A; printf 'source "https://rubygems.org"\n\ngem "mono", path: "libs/mono"\n' > $d/Gemfile ;;
esac
printf '**/vendor/bundle/\n**/.bundle/\n' > $d/.gitignore
for p in $A $B; do (cd $d/$p && bundle config set --local path vendor/bundle > /dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install $p: |"); done
(cd $d && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)
post() { local f=$d.$1; rm -rf $f; mkdir -p $f; (cd $d && git ls-files -co --exclude-standard | tar cf - --ignore-failed-read -T - 2>/dev/null) | (cd $f && tar xf -)
  for p in $A $B; do
    o=$(cd $f/$p && bundle config set --local path vendor/bundle > /dev/null && BUNDLE_FROZEN=true bundle install 2>&1); c=$?
    echo "     [$1] frozen install in $p: exit $c: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' ' ' | cut -c1-360)"
    echo "     [$1] rack loaded in $p: $(cd $f/$p && bundle exec ruby -e 'require "rack"; f=$LOADED_FEATURES.grep(/\/rack\.rb$/).first; puts File.read(f).end_with?("socket-patched 1\n") ? "PATCHED" : "upstream"' 2>&1 | tail -1 | cut -c1-200)"
    cp $f/$p/Gemfile.lock $f/$p/Gemfile.lock.asinstalled 2>/dev/null
    o=$(cd $f/$p && bundle lock 2>&1); echo "     [$1] bundle lock in $p: exit $?, the lock $(cmp -s $f/$p/Gemfile.lock $f/$p/Gemfile.lock.asinstalled && echo 'is unchanged' || echo CHANGES)"; diff $f/$p/Gemfile.lock.asinstalled $f/$p/Gemfile.lock | head -12 | sed 's/^/          /'
  done; }
echo "== bundler $(bundle --version | tr -d '\n'), $LAYOUT, $MODE"; post before
out=$(cd $d && $SP scan --mode $MODE --yes $SVC 2>&1); echo " scan --mode $MODE from the root: exit $?"; echo "$out" | grep -v '^$' | grep -v 'does not look like a Socket API token\|Got: fake' | tail -${TAILN:-14} | cut -c1-600 | sed 's/^/     /'
(cd $d && git status --short | sed 's/^/     changed: /'; git add -A; git -c user.name=rows -c user.email=rows@example.invalid commit -q -m scanned)
post after
if [ $MODE = vendored ]; then UNDO="vendor --revert"; else UNDO=rollback; fi
[ -n "$UNDOCMD" ] && UNDO=$UNDOCMD
out=$(cd $d && $SP $UNDO --yes $SVC 2>&1); echo " $UNDO from the root: exit $?"; echo "$out" | grep -v '^$' | grep -v 'does not look like a Socket API token\|Got: fake' | tail -${TAILN:-14} | cut -c1-600 | sed 's/^/     /'
(cd $d && echo "     vs the start: $(git diff --stat HEAD~1 | tail -1) $(git status --short | grep '^??' | tr '\n' ';')")
post undone
