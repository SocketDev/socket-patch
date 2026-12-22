#!/bin/bash
# rows.sh <cli> <work-dir> <source-url> [row ...]: a gem locked as its ruby gem
# alone (`PLATFORMS ruby`) with a precompiled build installed beside the ruby
# gem in the project's own Bundler path, the state `vex` excuses when Bundler
# is "certain to load the ruby gem" (#2892, #2894). The ruby gem holds the
# patch; the prebuild holds the original bytes. Each row forces the ruby
# platform another way (or does not): does `vex` attest, and which copy does
# real Bundler load?
# ROW_BUNDLER=<version> runs a row on that Bundler.
# <source-url> serves `demoplat` 1.0.0 as a ruby gem and as an x86_64-linux
# build, and `wrapper` 1.0.0, which depends on it (README: how to build it).
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; shift 3
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
[ $# -gt 0 ] || set -- none local env global gem local-false+env env-false+global env-empty+global local+ignore env-off local-nospace gem+wrapper-first gem+wrapper-last transitive+local gem-in-group gem-in-group+without gem-computed gem-rocket gem-twice gem-platforms deployment+local
q() { "$@" >/dev/null 2>&1; }
n=0
for spec in "$@"; do
  n=$((n+1)); tag=$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_'); P="$W/p$n-$tag"
  mkdir "$P" || { echo "[$spec] $P exists"; continue; }
  export HOME="$W/home$n" GEM_HOME="$W/gemhome$n"; mkdir -p "$HOME" "$GEM_HOME"; cd "$P"; git init -q .
  unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE
  # ROW_BUNDLER=<version>: that Bundler, installed into the row's gem home.
  unset BUNDLER_VERSION
  if [ -n "${ROW_BUNDLER:-}" ]; then
    gem install -q --no-document bundler -v "$ROW_BUNDLER" >/dev/null 2>&1 || { echo "[$spec] bundler $ROW_BUNDLER did not install"; continue; }
    export BUNDLER_VERSION=$ROW_BUNDLER
    [ "$(bundle --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1)" = "$ROW_BUNDLER" ] || { echo "[$spec] bundle is not $ROW_BUNDLER: $(bundle --version 2>&1 | tail -1)"; continue; }
  fi
  plain='gem "demoplat", "1.0.0"'; decl=$plain; extra=''
  case "$spec" in
    gem|gem+wrapper-first|gem+wrapper-last) decl='gem "demoplat", "1.0.0", force_ruby_platform: true';;
    gem-in-group*) decl='group :test do
  gem "demoplat", "1.0.0", force_ruby_platform: true
end';;
    gem-computed) decl='gem "demoplat", "1.0.0", force_ruby_platform: ENV["ROW_MUSL"] == "1"';;
    gem-rocket) decl='gem "demoplat", "1.0.0", :force_ruby_platform => true';;
    gem-twice) decl='gem "demoplat", "1.0.0", force_ruby_platform: true
gem "demoplat", "1.0.0"';;
    gem-platforms) decl='gem "demoplat", "1.0.0", force_ruby_platform: true, platforms: :jruby';;
    transitive+local) decl=''; plain='';;
  esac
  case "$spec" in gem+wrapper-first|transitive+local|gem-in-group*|gem-platforms) extra='gem "wrapper", "1.0.0"';; esac
  gemfile() { case "$spec" in gem+wrapper-last) printf 'source "%s"\n%s\n%s\n' "$SRC" "$1" 'gem "wrapper", "1.0.0"';; *) printf 'source "%s"\n%s\n%s\n' "$SRC" "$extra" "$1";; esac > Gemfile; }
  gemfile "$plain"
  q bundle config set --local path vendor/bundle
  # A ruby-only lock: what `bundle lock` writes under the setting (the
  # default here), or ROW_LOCK=remove: the platform removed from a full lock
  # (Bundler 2.3 leaves the platform build listed then).
  if [ "${ROW_LOCK:-setting}" = remove ]; then q bundle lock; q bundle lock --add-platform ruby; q bundle lock --remove-platform x86_64-linux
  else BUNDLE_FORCE_RUBY_PLATFORM=true bundle lock >/dev/null 2>&1; fi
  q bundle install                                             # before the switch: the prebuild
  gemfile "$decl"                                              # the row's declaration
  q bundle install
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle install >/dev/null 2>&1   # the ruby gem beside it, whatever the row forces
  # The forcing of this row, for Bundler and for socket-patch alike.
  E=()
  case "$spec" in
    none|gem|gem+wrapper-first|gem+wrapper-last|gem-in-group|gem-computed|gem-rocket|gem-twice|gem-platforms) ;;
    gem-in-group+without) E=(BUNDLE_WITHOUT=test);;
    local|transitive+local) q bundle config set --local force_ruby_platform true;;
    deployment+local) q bundle config set --local force_ruby_platform true; q bundle config set --local deployment true;;
    env) E=(BUNDLE_FORCE_RUBY_PLATFORM=true);;
    env-off) E=(BUNDLE_FORCE_RUBY_PLATFORM=off);;
    global) q bundle config set --global force_ruby_platform true;;
    local-false+env) q bundle config set --local force_ruby_platform false; E=(BUNDLE_FORCE_RUBY_PLATFORM=true);;
    env-false+global) q bundle config set --global force_ruby_platform true; E=(BUNDLE_FORCE_RUBY_PLATFORM=false);;
    env-empty+global) q bundle config set --global force_ruby_platform true; E=(BUNDLE_FORCE_RUBY_PLATFORM=);;
    local+ignore) q bundle config set --local force_ruby_platform true; E=(BUNDLE_IGNORE_CONFIG=1 BUNDLE_PATH=vendor/bundle);;
    local-nospace) printf 'BUNDLE_FORCE_RUBY_PLATFORM:true\n' >> .bundle/config;;
    *) echo "[$spec] unknown row"; continue;;
  esac
  gems=$(ls -d vendor/bundle/ruby/*/gems); ruby_copy="$gems/demoplat-1.0.0"; pre_copy="$gems/demoplat-1.0.0-x86_64-linux"
  [ -f "$ruby_copy/lib/demoplat.rb" ] && [ -f "$pre_copy/lib/demoplat.rb" ] || { echo "[$spec] both copies are not installed: $(ls "$gems" | tr '\n' ' ')"; continue; }
  cp "$pre_copy/lib/demoplat.rb" "$W/orig$n.rb"
  python3 "$STAGE" "$P" "eeeeeeee-0000-4000-8000-00000000000$((n%10))=pkg:gem/demoplat@1.0.0=package/lib/demoplat.rb=$ruby_copy/lib/demoplat.rb=\n# SOCKET_PATCHED\n" >/dev/null
  sp() { env ${E[@]+"${E[@]}"} SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
  a=$(sp apply --offline 2>&1); ac=$?; printf '%s\n' "$a" > apply.out
  cp "$W/orig$n.rb" "$pre_copy/lib/demoplat.rb"                # the prebuild keeps the original bytes
  c=$(sp apply --check --offline 2>&1); cc=$?; printf '%s\n' "$c" > check.out
  v=$(sp vex --product pkg:generic/app@1 -O - 2>vex.err); vc=$?
  st=$(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')
  why=$(grep -m1 -o 'omitting.*' vex.err | sed 's/.*(\([a-z_]*\)).*/\1/' | cut -c1-40)
  loaded=$(env ${E[@]+"${E[@]}"} bundle exec ruby -e 'require "demoplat"; d=Gem.loaded_specs["demoplat"].full_gem_path; puts File.basename(d) + " " + (File.read(File.join(d, "lib/demoplat.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched")' 2>&1 | tail -1 | cut -c1-90)
  lockspecs=$(grep -c '^    demoplat (' Gemfile.lock)
  printf '[%-22s] lock lists %s build | apply exit %s | apply --check exit %s | vex exit %s %-14s %-14s | Bundler loads %s\n' "$spec" "$lockspecs" "$ac" "$cc" "$vc" "$st" "${why:+($why)}" "$loaded"
done
