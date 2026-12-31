#!/bin/bash
# usage: forced.sh <work dir of a finished rows.sh run> <bundler version>
# The pair the scan refuses to write, made by hand: the vendored copy of the `above:tilde` row as a path gem
# BELOW `gemspec`, locked by an unfrozen `bundle install`, then installed frozen in a fresh clone.
W=$(cd "$1" && pwd); BV=$2
export HOME="$W/home" GEM_HOME="$W/gemhome" BUNDLE_USER_HOME="$W/bhome" BUNDLER_VERSION=$BV PATH="$W/gemhome/bin:$PATH"
unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE BUNDLE_WITHOUT BUNDLE_FROZEN BUNDLE_DEPLOYMENT
d=$W/forced; rm -rf $d $d-frozen $d-deploy; mkdir -p $d; cd $d; git init -q .
cp -a $W/above-tilde/.socket . ; cp $W/above-tilde/mylib.gemspec .
vend=$(cd $d && ls -d .socket/vendor/gem/*/rack-2.2.3)
printf 'source "https://rubygems.org"\ngemspec\ngem "rack", "2.2.3", path: "%s"\n' "$vend" > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1; printf 'vendor/bundle/\n.bundle/\n' > .gitignore
bundle install > $d.inst.log 2>&1; echo "== Bundler $(bundle --version | grep -o '[0-9][0-9.]*' | head -1), the forced pair: bundle install exit $?; the lock: $(grep -n "^  rack" Gemfile.lock | tr '\n' ' ')"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm forced
for mode in BUNDLE_FROZEN BUNDLE_DEPLOYMENT; do f=$d-$mode; rm -rf $f; git clone -q $d $f; ( cd $f; bundle config set --local path vendor/bundle >/dev/null 2>&1; env $mode=true bundle install > $f.log 2>&1; echo "   a fresh clone, $mode=true bundle install: exit $?  $(grep -v '^$' $f.log | grep -i -m2 'frozen\|deployment\|changed\|gemspec\|error' | tr '\n' ' ' | cut -c1-330)" ); done
