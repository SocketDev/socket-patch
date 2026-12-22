#!/bin/bash
# shapes.sh <cli> <work-dir> <source-url> [row ...]: the rows of rows.sh for
# the ways a project can state the gem's own `force_ruby_platform: true`
# other than one plain line of the root Gemfile: a file loaded with
# `eval_gemfile` (plainly, or inside a conditional, a `platforms`,
# `install_if` or `group` block, behind `cond &&`, under a modifier, one
# load further on), `gems.rb`, a second manifest Bundler is pointed at, and
# Ruby that does not run the line it holds (a conditional or a block in the
# Gemfile, a condition continued from the line before, a brace block, a
# block comment, `__END__`, a method never called). The condition is
# ENV["ROW_MUSL"], unset in every run. `wrapper` depends on `demoplat`, so where Ruby does not run the
# declaration the gem is still locked and loaded, without its options.
# Per row: `apply --check`, `vex`, and the build `bundle exec ruby` loads.
# ROW_BUNDLER=<version> runs a row on that Bundler.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; shift 3
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
OPT='gem "demoplat", "1.0.0", force_ruby_platform: true'
PLAIN='gem "demoplat", "1.0.0"'
WRAP='gem "wrapper", "1.0.0"'
[ $# -gt 0 ] || set -- evalfile evalplain-first+gem gem+evalplain-last instance-eval-plain+gem and-continued and-word-continued or-continued or-word-continued backslash-continued ternary-continued brace-install-if brace-platforms brace-group+without block-comment after-end def-never-called lambda-never-called if-block unless-block case-block platforms-block install-if-block gemsrb gemsrb-plain+gemfile-opt config-gemfile-other env-gemfile-other evalfile-in-if-block evalfile-in-unless-block evalfile-in-case evalfile-if-modifier evalfile-and-continued evalfile-in-platforms-block evalfile-in-install-if evalfile-in-group+without evalfile-in-group evalfile-chain-if-block
q() { "$@" >/dev/null 2>&1; }
n=0
for spec in "$@"; do
  n=$((n+1)); tag=$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_'); P="$W/s$n-$tag"
  mkdir "$P" || { echo "[$spec] $P exists"; continue; }
  export HOME="$W/shome$n" GEM_HOME="$W/sgemhome$n"; mkdir -p "$HOME" "$GEM_HOME"; cd "$P"; git init -q .
  unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE BUNDLER_VERSION ROW_MUSL
  if [ -n "${ROW_BUNDLER:-}" ]; then
    gem install -q --no-document bundler -v "$ROW_BUNDLER" >/dev/null 2>&1 || { echo "[$spec] bundler $ROW_BUNDLER did not install"; continue; }
    export BUNDLER_VERSION=$ROW_BUNDLER
    [ "$(bundle --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1)" = "$ROW_BUNDLER" ] || { echo "[$spec] bundle is not $ROW_BUNDLER"; continue; }
  fi
  MAN=Gemfile; LOCK=Gemfile.lock; E=()
  case "$spec" in gemsrb*) MAN=gems.rb; LOCK=gems.locked;; esac
  # The manifest the lock is made from: the gem and its wrapper, no option.
  printf 'source "%s"\n%s\n%s\n' "$SRC" "$WRAP" "$PLAIN" > "$MAN"
  q bundle config set --local path vendor/bundle
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle lock >/dev/null 2>&1    # PLATFORMS ruby
  q bundle install                                               # the prebuild
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle install >/dev/null 2>&1 # the ruby gem beside it
  # The row's manifest.
  body() { printf 'source "%s"\n%s\n' "$SRC" "$1" > "${2:-$MAN}"; }
  case "$spec" in
    evalfile) body "$WRAP
eval_gemfile \"Gemfile.shared\""; printf '%s\n' "$OPT" > Gemfile.shared;;
    evalplain-first+gem) body "$WRAP
eval_gemfile \"Gemfile.shared\"
$OPT"; printf '%s\n' "$PLAIN" > Gemfile.shared;;
    gem+evalplain-last) body "$WRAP
$OPT
eval_gemfile \"Gemfile.shared\""; printf '%s\n' "$PLAIN" > Gemfile.shared;;
    instance-eval-plain+gem) body "$WRAP
instance_eval(File.read(File.expand_path(\"Gemfile.shared\", __dir__)))
$OPT"; printf '%s\n' "$PLAIN" > Gemfile.shared;;
    and-continued) body "$WRAP
ENV[\"ROW_MUSL\"] &&
  gem(\"demoplat\", \"1.0.0\", force_ruby_platform: true)";;
    and-word-continued) body "$WRAP
ENV[\"ROW_MUSL\"] and
  $OPT";;
    or-continued) body "$WRAP
ENV[\"ROW_MUSL\"].nil? ||
  gem(\"demoplat\", \"1.0.0\", force_ruby_platform: true)";;
    brace-install-if) body "$WRAP
install_if(-> { ENV[\"ROW_MUSL\"] == \"1\" }) {
  $OPT
}";;
    brace-platforms) body "$WRAP
platforms(:jruby) {
  $OPT
}";;
    brace-group+without) body "$WRAP
group(:test) {
  $OPT
}"; E=(BUNDLE_WITHOUT=test);;
    block-comment) body "$WRAP
=begin
$OPT
=end";;
    after-end) body "$WRAP
__END__
$OPT";;
    def-never-called) body "$WRAP
def musl_gems
  $OPT
end";;
    lambda-never-called) body "$WRAP
musl_gems = lambda do
  $OPT
end";;
    evalfile-in-if-block) body "$WRAP
if ENV[\"ROW_MUSL\"]
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-in-unless-block) body "$WRAP
unless ENV[\"ROW_MUSL\"].nil?
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-if-modifier) body "$WRAP
eval_gemfile \"Gemfile.musl\" if ENV[\"ROW_MUSL\"]"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-and-continued) body "$WRAP
ENV[\"ROW_MUSL\"] &&
  eval_gemfile(\"Gemfile.musl\")"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-in-platforms-block) body "$WRAP
platforms :jruby do
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-in-install-if) body "$WRAP
install_if -> { ENV[\"ROW_MUSL\"] == \"1\" } do
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-in-group+without) body "$WRAP
group :test do
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl; E=(BUNDLE_WITHOUT=test);;
    evalfile-in-group) body "$WRAP
group :test do
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-in-case) body "$WRAP
case ENV[\"ROW_MUSL\"]
when \"1\"
  eval_gemfile \"Gemfile.musl\"
end"; printf '%s\n' "$OPT" > Gemfile.musl;;
    evalfile-chain-if-block) body "$WRAP
eval_gemfile \"Gemfile.mid\""; printf 'if ENV["ROW_MUSL"]\n  eval_gemfile "Gemfile.musl"\nend\n' > Gemfile.mid; printf '%s\n' "$OPT" > Gemfile.musl;;
    if-block) body "$WRAP
if ENV[\"ROW_MUSL\"]
  $OPT
end";;
    backslash-continued) body "$WRAP
ENV[\"ROW_MUSL\"] && \\
  gem(\"demoplat\", \"1.0.0\", force_ruby_platform: true)";;
    unless-block) body "$WRAP
unless ENV[\"ROW_MUSL\"].nil?
  $OPT
end";;
    case-block) body "$WRAP
case ENV[\"ROW_MUSL\"]
when \"1\"
  $OPT
end";;
    platforms-block) body "$WRAP
platforms :jruby do
  $OPT
end";;
    install-if-block) body "$WRAP
install_if -> { ENV[\"ROW_MUSL\"] == \"1\" } do
  $OPT
end";;
    ternary-continued) body "$WRAP
ENV[\"ROW_MUSL\"] ?
  gem(\"demoplat\", \"1.0.0\", force_ruby_platform: true) : nil";;
    or-word-continued) body "$WRAP
ENV[\"ROW_MUSL\"].nil? or
  $OPT";;
    gemsrb) body "$WRAP
$OPT";;
    gemsrb-plain+gemfile-opt) body "$WRAP
$OPT" Gemfile; cp gems.locked Gemfile.lock;;
    config-gemfile-other) cp Gemfile Gemfile.other; cp Gemfile.lock Gemfile.other.lock; body "$WRAP
$OPT"; q bundle config set --local gemfile Gemfile.other;;
    env-gemfile-other) cp Gemfile Gemfile.other; cp Gemfile.lock Gemfile.other.lock; body "$WRAP
$OPT"; E=(BUNDLE_GEMFILE="$P/Gemfile.other");;
    *) echo "[$spec] unknown row"; continue;;
  esac
  env ${E[@]+"${E[@]}"} bundle install > install.out 2>&1 || { echo "[$spec] bundle install fails on the row's manifest: $(tail -1 install.out | cut -c1-120)"; continue; }
  gems=$(ls -d vendor/bundle/ruby/*/gems); ruby_copy="$gems/demoplat-1.0.0"; pre_copy="$gems/demoplat-1.0.0-x86_64-linux"
  [ -f "$ruby_copy/lib/demoplat.rb" ] && [ -f "$pre_copy/lib/demoplat.rb" ] || { echo "[$spec] both copies are not installed: $(ls "$gems" | tr '\n' ' ')"; continue; }
  cp "$pre_copy/lib/demoplat.rb" "$W/sorig$n.rb"
  python3 "$STAGE" "$P" "eeeeeeee-0000-4000-8000-00000000000$((n%10))=pkg:gem/demoplat@1.0.0=package/lib/demoplat.rb=$ruby_copy/lib/demoplat.rb=\n# SOCKET_PATCHED\n" >/dev/null
  sp() { env ${E[@]+"${E[@]}"} SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
  a=$(sp apply --offline 2>&1); ac=$?; printf '%s\n' "$a" > apply.out
  cp "$W/sorig$n.rb" "$pre_copy/lib/demoplat.rb"                # the prebuild keeps the original bytes
  c=$(sp apply --check --offline 2>&1); cc=$?; printf '%s\n' "$c" > check.out
  v=$(sp vex --product pkg:generic/app@1 -O - 2>vex.err); vc=$?
  st=$(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')
  why=$(grep -m1 -o 'omitting.*' vex.err | sed 's/.*(\([a-z_]*\)).*/\1/' | cut -c1-40)
  loaded=$(env ${E[@]+"${E[@]}"} bundle exec ruby -e 'require "demoplat"; d=Gem.loaded_specs["demoplat"].full_gem_path; puts File.basename(d) + " " + (File.read(File.join(d, "lib/demoplat.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched")' 2>&1 | tail -1 | cut -c1-90)
  lockspecs=$(grep -c '^    demoplat (' "$( [ "${#E[@]}" -gt 0 ] && [ "$spec" = env-gemfile-other ] && echo Gemfile.other.lock || echo "$LOCK")")
  printf '[%-26s] lock lists %s build | apply exit %s | apply --check exit %s | vex exit %s %-14s %-14s | Bundler loads %s\n' "$spec" "$lockspecs" "$ac" "$cc" "$vc" "$st" "${why:+($why)}" "$loaded"
done
