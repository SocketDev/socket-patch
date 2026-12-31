#!/bin/bash
# usage: rows.sh <new work dir> <socket-patch binary> <repo> <tools/rows> <bundler version> [shape:devreq ...]
# A gem's own project (a `gemspec` directive in the Gemfile) whose gemspec declares a development dependency
# on the gem a vendored scan wires (rack 2.2.3).  The scan's text says bundler 2.7+ merges that dependency
# into the vendored requirement and then rejects the lock under frozen mode, unless the `gem` line stands
# above `gemspec`.  Each row: bundle install, the scan, then a frozen install of the scan's commit in a
# fresh clone (BUNDLE_FROZEN=true), and one in deployment mode.
#   shape: above (the `gem "rack"` line above `gemspec`) | below | none-in-gemfile (rack only through the gemspec)
#   devreq: tilde (~> 2.2) | exact (= 2.2.3) | none (no development dependency: the control)
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; TOOLS=$4; BV=$5; shift 5
[ $# -gt 0 ] || set -- below:tilde above:tilde below:exact below:none above:none
GEM=rack; VER=2.2.3; U=6f1e2d3c-4b5a-4978-8a6b-0c1d2e3f4a5b
export HOME="$W/home" GEM_HOME="$W/gemhome" BUNDLE_USER_HOME="$W/bhome"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME" "$W/svc"
unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE BUNDLE_WITHOUT BUNDLE_FROZEN BUNDLE_DEPLOYMENT
gem install -q --no-document bundler -v "$BV" >/dev/null 2>&1 || { echo "bundler $BV did not install"; exit 1; }
export BUNDLER_VERSION=$BV PATH="$GEM_HOME/bin:$PATH"
(cd "$W/svc" && gem fetch $GEM -v $VER >/dev/null 2>&1 && cp $GEM-$VER.gem upstream-$GEM-$VER.gem) || { echo "gem fetch failed"; exit 1; }
ruby "$TOOLS/wrapgem/svc.rb" "$REPO/tests/nokogiri/patch_service.rb" $GEM $VER $U "$W/svc" SOCKET_PATCHED > "$W/svc.out" 2> "$W/svc.err" & PID=$!; trap 'kill $PID 2>/dev/null' EXIT
for i in $(seq 1 40); do URL=$(head -1 "$W/svc.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.5; done
[ -n "$URL" ] || { echo "the stand-in did not start: $(head -3 "$W/svc.err")"; exit 1; }
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])
for ev in e.get('events',[]):
    t=(ev.get('error') or ev.get('reason') or '')
    if 'gemspec' in t: print('      ', ev.get('action'), '|', t[:420])
for w in e.get('warnings') or []:
    if 'gemspec' in (w.get('detail') or ''): print('       warning', w.get('code'), '|', w['detail'][:420])" $1; }
loaded() { ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts(File.read(File.join(d, "lib/#{g}.rb")).include?("SOCKET_PATCHED") ? "patched" : "upstream")' 2>&1 | tail -1 | cut -c1-120; }
frozen() { # name env...
  local f=$d-$1; rm -rf $f; git clone -q $d $f; ( cd $f; shift; bundle config set --local path vendor/bundle >/dev/null 2>&1
    env "$@" bundle install > $f.log 2>&1; rc=$?; echo "exit $rc$( [ $rc = 0 ] && echo ", loads $(env "$@" bash -c "$(declare -f loaded); GEM=$GEM loaded")" || echo ": $(grep -m1 -i 'frozen\|deployment\|changed\|error' $f.log | cut -c1-200)")" ); }
echo "== Bundler $(bundle --version | grep -o '[0-9][0-9.]*' | head -1)"
for row in "$@"; do shape=${row%%:*}; dev=${row##*:}
  d=$W/$shape-$dev; mkdir -p $d; cd $d; git init -q .
  case $dev in tilde) devline='  s.add_development_dependency "rack", "~> 2.2"';; exact) devline='  s.add_development_dependency "rack", "= 2.2.3"';; none) devline='';; esac
  printf 'Gem::Specification.new do |s|\n  s.name = "mylib"\n  s.version = "0.1.0"\n  s.summary = "x"\n  s.authors = ["a"]\n  s.files = []\n%s\nend\n' "$devline" > mylib.gemspec
  case $shape in above) printf 'source "https://rubygems.org"\ngem "rack", "2.2.3"\ngemspec\n' > Gemfile;; below) printf 'source "https://rubygems.org"\ngemspec\ngem "rack", "2.2.3"\n' > Gemfile;; none-in-gemfile) printf 'source "https://rubygems.org"\ngemspec\n' > Gemfile;; esac
  bundle config set --local path vendor/bundle >/dev/null 2>&1; printf 'vendor/bundle/\n.bundle/\n' > .gitignore
  bundle install > $d.inst.log 2>&1; i=$?
  git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
  echo "-- $shape, development dependency: $dev; bundle install exit $i; the lock's requirement: $(grep -n "^  rack" Gemfile.lock | tr '\n' ' ')"
  env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 $BIN scan --mode vendored --yes --json $SVC > $d.scan.json 2> $d.scan.err; echo "   scan: exit $? $(summ $d.scan.json)"
  echo "   Gemfile: $(grep -n 'rack' Gemfile | tr '\n' '|' | cut -c1-200)  lock: $(grep -n "^  rack" Gemfile.lock | tr '\n' ' ')"
  git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm scanned --allow-empty
  echo "   a fresh clone, BUNDLE_FROZEN=true bundle install: $(frozen frozen BUNDLE_FROZEN=true)"
  echo "   a fresh clone, BUNDLE_DEPLOYMENT=true bundle install: $(frozen deploy BUNDLE_DEPLOYMENT=true)"
  env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 $BIN vendor --check --json > $d.check.json 2>/dev/null; echo "   vendor --check: exit $?"
done
