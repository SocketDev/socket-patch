#!/bin/bash
# rows.sh <work-dir> <cli> <stage.py> [layout ...]
# The remedy `native_extension_restore_failed` prints, followed with the real tools.
# A Bundler project with bcrypt 3.1.20 (a gem RubyGems builds at install), per layout:
#   home     no Bundler path: the gem is in the gem home (GEM_HOME)
#   path     `bundle config set --local path vendor/bundle`
#   deploy   `bundle config set --local deployment true` (Bundler's path is vendor/bundle)
#   envpath  BUNDLE_PATH names a directory outside the project
# Each layout runs twice in directories of its own (nothing is deleted or restored in place):
# an agent record that appends a line to a C source, `apply --offline` (the real rebuild), the
# backup of the original build moved away, `rollback` with no compiler on PATH (the refusal),
# then one of (REMEDIES, default "gem bundle"): gem, the remedy as printed (`gem pristine bcrypt
# --extensions`); bundle, `bundle pristine bcrypt`; exec, the printed command under `bundle exec`;
# twohomes, the printed command where the gem home holds its own copy of the release. After each: whether the loaded .so holds the patch, and `rollback` again.
# Needs ruby, bundler, gcc, make, rubygems.org. A fresh <work-dir> per run.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; STAGE=$3; shift 3
[ -e "$W/used" ] && { echo "use a fresh work dir"; exit 2; }; touch "$W/used"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
# A PATH with every command of this one but the compilers.
P=$W/shim; mkdir -p "$P"
( IFS=:; for p in $PATH; do for f in "$p"/*; do [ -x "$f" ] || continue; b=$(basename "$f")
    case $b in gcc*|cc|c++|g++*|clang*|cpp|c89|c99|*-linux-gnu-gcc*|*-linux-gnu-g++*|*-linux-gnu-cpp*) continue;; esac
    [ -e "$P/$b" ] || ln -s "$f" "$P/$b"; done; done )
summ() { python3 -c 'import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print("(no JSON)"); sys.exit()
print(e.get("status"), {k:v for k,v in (e.get("summary") or {}).items() if v}, [(v.get("action"), v.get("errorCode"), (v.get("error") or "").split(chr(10))[0]) for v in e.get("events",[])])' "$1" | sed "s#$W/##g"; }
one() { # one <layout> <remedy: gem|bundle>
  local kind=$1 remedy=$2; local D=$W/$kind-$remedy/app; mkdir -p "$D" "$W/$kind-$remedy/gemhome" "$W/$kind-$remedy/aside"; cd "$D"; git init -q .
  printf 'source "https://rubygems.org"\ngem "bcrypt", "3.1.20"\n' > Gemfile
  export GEM_HOME=$W/$kind-$remedy/gemhome; unset BUNDLE_PATH BUNDLE_DEPLOYMENT
  local HOME_DIR
  case $kind in
    home)    bundle install >/dev/null 2>&1; HOME_DIR=$GEM_HOME;;
    path)    bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install >/dev/null 2>&1; HOME_DIR=$D/vendor/bundle/ruby/3.3.0;;
    deploy)  bundle lock >/dev/null 2>&1; bundle config set --local deployment true >/dev/null 2>&1; bundle install >/dev/null 2>&1; HOME_DIR=$D/vendor/bundle/ruby/3.3.0;;
    envpath) export BUNDLE_PATH=$W/$kind-$remedy/bundlepath; bundle install >/dev/null 2>&1; HOME_DIR=$BUNDLE_PATH/ruby/3.3.0;;
  esac
  local G=$HOME_DIR/gems/bcrypt-3.1.20
  [ -d "$G" ] || { echo "== $kind: bcrypt is not at ${G#$W/}"; return; }
  so() { echo "      the .so holds the patch: $(strings "$G/lib/bcrypt_ext.so" 2>/dev/null | grep -c SOCKET_PATCHED_STR); bundle exec ruby loads: $(cd "$D" && bundle exec ruby -e 'require "bcrypt"; puts $LOADED_FEATURES.grep(/bcrypt_ext/).first' 2>&1 | tail -1 | sed "s#$W/##" | cut -c1-110)"; }
  python3 "$STAGE" "$D" "eeeeeeee-0000-4000-8000-0000000000b1=pkg:gem/bcrypt@3.1.20=package/ext/mri/bcrypt_ext.c=$G/ext/mri/bcrypt_ext.c=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null
  echo "== $kind, then the $remedy remedy: the gem is in ${HOME_DIR#$W/}"
  "$BIN" apply --offline --json > "$W/o.json" 2>/dev/null; echo "    apply --offline: exit $? $(summ "$W/o.json")"; so
  mv "$G/.socket-patch-native-orig" "$W/$kind-$remedy/aside/"
  env PATH="$P" "$BIN" rollback --offline --yes --json > "$W/o.json" 2>/dev/null; echo "    rollback (the backup gone, no compiler): exit $? $(summ "$W/o.json")"; so
  case $remedy in
  gem)
    ( gem pristine bcrypt --extensions ) > "$W/o.txt" 2>&1; echo "    \$ gem pristine bcrypt --extensions: exit $? | $(grep -v '^$' "$W/o.txt" | grep -v '^\s*/' | head -3 | tr -s ' \n' ' ' | cut -c1-150)";;
  twohomes)  # the gem home holds its own copy of the release (a machine-wide `gem install`)
    gem install bcrypt -v 3.1.20 --no-document > /dev/null 2>&1
    ( gem pristine bcrypt --extensions ) > "$W/o.txt" 2>&1; echo "    \$ gem install bcrypt -v 3.1.20; gem pristine bcrypt --extensions: exit $? | $(grep -v '^$' "$W/o.txt" | grep -v '^\s*/' | head -3 | tr -s ' \n' ' ' | cut -c1-150)";;
  exec)
    ( bundle exec gem pristine bcrypt --extensions ) > "$W/o.txt" 2>&1; echo "    \$ bundle exec gem pristine bcrypt --extensions: exit $? | $(grep -v '^$' "$W/o.txt" | grep -v '^\s*/' | head -4 | tr -s ' \n' ' ' | sed "s#$W/##g" | cut -c1-260)";;
  bundle)
    ( bundle pristine bcrypt ) > "$W/o.txt" 2>&1; echo "    \$ bundle pristine bcrypt: exit $? | $(grep -v '^$' "$W/o.txt" | head -2 | tr -s ' \n' ' ' | cut -c1-150)";;
  esac
  so
  "$BIN" rollback --offline --yes --json > "$W/o.json" 2>/dev/null; echo "    rollback again: exit $? $(summ "$W/o.json")"; so
  echo "      .socket: $(ls -A "$D/.socket" 2>/dev/null | tr '\n' ' ')"
}
for kind in "${@:-home path deploy envpath}"; do for k in $kind; do for r in ${REMEDIES:-gem bundle}; do one "$k" "$r"; done; done; done
