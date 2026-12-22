#!/bin/bash
# condecl.sh <cli> <work-dir> <source-url> <service-url> [row ...]: a gem
# the lock holds as another gem's dependency (`wrapper` depends on
# `demoplat`) and that the manifest declares only where a condition holds
# (ENV["ROW_MUSL"], unset while the lock is made and the scan runs). Hosted
# mode: `scan --mode hosted --yes`, what it wrote, then every Bundler
# command with the condition true and with it false, before and after.
# MODE=vendored runs the vendored scan instead.
# Rows: in-file-if (the `gem` call in an `if` block of the Gemfile),
# in-file-modifier (`gem … if cond`), evalfile-if (an `if` block around
# `eval_gemfile "Gemfile.musl"`, which holds the call), evalfile-modifier
# (`eval_gemfile "Gemfile.musl" if cond`), evalfile-platforms (a
# `platforms :jruby do` block around the include), evalfile (no condition:
# the control). ROW_BUNDLER=<version> runs a row on that Bundler.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; URL=$4; shift 4
[ $# -gt 0 ] || set -- in-file-if in-file-modifier evalfile-if evalfile-modifier evalfile-platforms evalfile
q() { "$@" >/dev/null 2>&1; }
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
summary() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print("no envelope"); sys.exit()
ev=[(v.get("action"), v.get("purl","").split("/")[-1]) for v in e.get("events",[])]
print("status", e.get("status"), "| events", ev, "| warnings", [w.get("code") for w in e.get("warnings",[])])
PY
}
n=0
for spec in "$@"; do
  n=$((n+1)); P="$W/c$n-$spec"; mkdir "$P" || { echo "[$spec] $P exists"; continue; }
  export HOME="$W/chome$n" GEM_HOME="$W/cgemhome$n" BUNDLE_USER_HOME="$W/cbhome$n"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME"; cd "$P"; git init -q .
  unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE BUNDLER_VERSION ROW_MUSL
  if [ -n "${ROW_BUNDLER:-}" ]; then
    gem install -q --no-document bundler -v "$ROW_BUNDLER" >/dev/null 2>&1 || { echo "[$spec] bundler $ROW_BUNDLER did not install"; continue; }
    export BUNDLER_VERSION=$ROW_BUNDLER
  fi
  DECL='gem "demoplat", "1.0.0"'
  case "$spec" in
    in-file-if) printf 'source "%s"\ngem "wrapper", "1.0.0"\nif ENV["ROW_MUSL"]\n  %s\nend\n' "$SRC" "$DECL" > Gemfile;;
    in-file-modifier) printf 'source "%s"\ngem "wrapper", "1.0.0"\n%s if ENV["ROW_MUSL"]\n' "$SRC" "$DECL" > Gemfile;;
    evalfile-if) printf 'source "%s"\ngem "wrapper", "1.0.0"\nif ENV["ROW_MUSL"]\n  eval_gemfile "Gemfile.musl"\nend\n' "$SRC" > Gemfile; printf '%s\n' "$DECL" > Gemfile.musl;;
    evalfile-modifier) printf 'source "%s"\ngem "wrapper", "1.0.0"\neval_gemfile "Gemfile.musl" if ENV["ROW_MUSL"]\n' "$SRC" > Gemfile; printf '%s\n' "$DECL" > Gemfile.musl;;
    evalfile-platforms) printf 'source "%s"\ngem "wrapper", "1.0.0"\nplatforms :jruby do\n  eval_gemfile "Gemfile.musl"\nend\n' "$SRC" > Gemfile; printf '%s\n' "$DECL" > Gemfile.musl;;
    evalfile) printf 'source "%s"\ngem "wrapper", "1.0.0"\neval_gemfile "Gemfile.musl"\n' "$SRC" > Gemfile; printf '%s\n' "$DECL" > Gemfile.musl;;
    *) echo "[$spec] unknown row"; continue;;
  esac
  q bundle config set --local path vendor/bundle
  # Vendored mode takes the portable ruby gem alone: install that one.
  [ "${MODE:-hosted}" = vendored ] && q bundle config set --local force_ruby_platform true
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle lock >/dev/null 2>&1   # a ruby-only lock: the stand-in serves the ruby gem alone
  q bundle install
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1
  both() { # <label>: every Bundler command, the condition false and true
    bundle exec ruby -e 'require "demoplat"; print :ok' > "$W/f.out" 2>&1; fc=$?; f=$(tail -1 "$W/f.out" | cut -c1-60)
    ROW_MUSL=1 bundle install > "$W/t.out" 2>&1; tc=$?; t=$(grep -m1 -i 'cannot\|complete' "$W/t.out" | cut -c1-110)
    echo "  $1: condition false: bundle exec exit=$fc ($f) | condition true: bundle install exit=$tc ($t)"
    git checkout -q -- Gemfile.lock 2>/dev/null   # the true run may add the gem to DEPENDENCIES
  }
  echo "== [$spec] Bundler $(bundle --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1), lock DEPENDENCIES: $(sed -n '/^DEPENDENCIES/,/^$/p' Gemfile.lock | sed 1d | tr -s ' \n' ' ')"
  both "before the scan"
  sp() { env SOCKET_RUBYGEMS_URL="$SRC" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
  out=$(sp scan --mode "${MODE:-hosted}" --yes --json $SVC 2>scan.err); sc=$?; printf '%s\n' "$out" > scan.json
  echo "  scan --mode ${MODE:-hosted} --yes: exit=$sc $(summary scan.json)"
  echo "  the scan's edit: $(git diff --stat -- . ':!vendor' | tail -1 | tr -s ' ') | $(git diff -- Gemfile Gemfile.musl | grep '^[+-][^+-]' | cut -c1-150 | tr '\n' ';')"
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm scanned >/dev/null 2>&1
  q bundle install
  both "after the scan "
done
