#!/bin/bash
# usage: two.sh <work-dir> <cli> <repo> <on|off> [hosted|vendored]     env: PORT (8479)
# Two Bundler projects (A, B) on rack 3.2.9, each with `path vendor/bundle`, on one Bundler user home.
# <on> sets BUNDLE_GLOBAL_GEM_CACHE=true: Bundler then keeps each downloaded .gem under
# <user home>/cache/gems/<host>.<port>.<md5 of the source's path>/ for every project of the account.
# B is never scanned. Every check deletes vendor/bundle and installs frozen, so only the pair and the
# caches decide which build lands. The newer patch is the same stand-in on the same port, another uuid.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; G=$4; MODE=${5:-hosted}; PORT=${PORT:-8479}
w=$W/$G-$MODE; rm -rf $w; mkdir -p $w/A $w/B $w/bhome $w/gemhome $w/svc0 $w/svc1
export GEM_HOME=$w/gemhome BUNDLE_USER_HOME=$w/bhome W=$w; unset BUNDLE_APP_CONFIG BUNDLE_GLOBAL_GEM_CACHE
[ $G = on ] && export BUNDLE_GLOBAL_GEM_CACHE=true
HERE=$(cd "$(dirname "$0")" && pwd)
svc() { # svc <n> <uuid> <mark>
  [ -n "${spid:-}" ] && { kill $spid; wait $spid 2>/dev/null; }
  SVC_PORT=$PORT ruby $HERE/svc_port.rb $REPO/tests/nokogiri/patch_service.rb rack 3.2.9 $2 $w/svc$1 "$3" > $w/svc$1.out 2>$w/svc$1.err & spid=$!
  for i in $(seq 1 60); do [ -s $w/svc$1.out ] && break; sleep 0.5; done; URL=$(head -1 $w/svc$1.out)
  SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"; }
trap '[ -n "${spid:-}" ] && kill $spid 2>/dev/null' EXIT
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost "$BIN" "$@"; }
q() { "$@" >/dev/null 2>&1; }
mk() { cd $w/$1; git init -q .; printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile; printf 'vendor/bundle\n' > .gitignore
  q bundle config set --local path vendor/bundle; bundle install > $w/mk-$1.log 2>&1; echo "  $1: first install: exit $?"
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1; cp Gemfile.lock $w/orig-$1.lock; cp Gemfile $w/orig-$1.gemfile; }
inst() { rm -rf vendor/bundle; NO_PROXY=127.0.0.1,localhost BUNDLE_FROZEN=true bundle install > $w/inst.log 2>&1; local rc=$?
  local b; b=$(bundle exec ruby -e 'require "rack"; s=Gem.loaded_specs["rack"]; t=File.read(File.join(s.full_gem_path,"lib/rack.rb")); puts(t[/# (socket-patched.*)$/,1] || "upstream")' 2>&1 | tail -1)
  printf '    %-44s exit %s  rack: %s %s\n' "$1" $rc "$b" "$([ $rc -ne 0 ] && grep -v '^$' $w/inst.log | tail -3 | tr '\n' ' ' | cut -c1-300)"; }
scan() { sp scan --mode $MODE --yes --json $SVC > $w/$1.json 2> $w/$1.err; echo "  A: $2: exit $?"; python3 -c "
import json,sys
try: e=json.load(open('$w/$1.json'))
except Exception as x: print('    not json',x, open('$w/$1.json').read()[:300]); sys.exit()
print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')}), sorted({wv.get('code') for wv in e.get('warnings',[])}), e.get('error') or '')"
  echo "    A's Gemfile: $(grep rack Gemfile | cut -c1-200)"; }
caches() { echo "    the user cache: $(cd $w/bhome 2>/dev/null && find . -name '*.gem' | sort | tr '\n' ' ')"; }
echo "== Bundler $(bundle --version), global_gem_cache $G, $MODE"
svc 0 11111111-1111-4111-8111-111111111111 "socket-patched"
mk B; inst "B, before A is scanned"
mk A; inst "A, before the scan"
scan s1 "scan --mode $MODE"
inst "A, after the scan"; caches
cd $w/B; inst "B, after A installed the patch"; cmp -s Gemfile.lock $w/orig-B.lock && echo "    B's Gemfile.lock: byte for byte"
cd $w/A
svc 1 22222222-2222-4222-8222-222222222222 "socket-patched 1"
scan s2 "scan, a newer patch on offer"
inst "A, after the newer patch"; caches
cd $w/B; inst "B, after A installed the newer patch"
cd $w/A
case $MODE in hosted) sp rollback --yes --json $SVC > $w/undo.json 2> $w/undo.err;; vendored) sp vendor --revert --yes --json $SVC > $w/undo.json 2> $w/undo.err;; esac; echo "  A: the undo: exit $?"
python3 -c "
import json
e=json.load(open('$w/undo.json')); print('   ',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({wv.get('code') for wv in e.get('warnings',[])}))"
cmp -s Gemfile.lock $w/orig-A.lock && cmp -s Gemfile $w/orig-A.gemfile && echo "    Gemfile and Gemfile.lock: byte for byte" || echo "    the pair DIFFERS from the original"
echo "    left: $(git status --porcelain | tr '\n' ';')"
inst "A, after the undo"
cd $w/B; inst "B, after A's undo"
