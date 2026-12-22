#!/bin/bash
# hosted.sh <cli> <work-dir> <source-url> <service-url> [row ...]: a project
# with a ruby-only lock and the precompiled build installed, through `scan
# --mode hosted --yes` against the repository's gem stand-in (README), then
# `bundle install`, the build the app loads, `vex`, and a rescan with `--vex`.
# Rows: none (nothing forces the ruby platform), local (the setting in
# .bundle/config), gem (`force_ruby_platform: true` on the gem).
# GEM and VER name the gem (default demoplat 1.0.0 from <source-url>; with
# GEM=nokogiri VER=1.18.10 pass https://rubygems.org). ROW_BUNDLER=<version>
# runs a row on that Bundler.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); SRC=$3; URL=$4; shift 4
GEM=${GEM:-demoplat}; VER=${VER:-1.0.0}
[ $# -gt 0 ] || set -- none local gem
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
  n=$((n+1)); P="$W/p$n-$spec"; mkdir "$P" || { echo "[$spec] $P exists"; continue; }
  export HOME="$W/home$n" GEM_HOME="$W/gemhome$n" BUNDLE_USER_HOME="$W/bhome$n"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME"; cd "$P"; git init -q .
  unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE BUNDLER_VERSION
  if [ -n "${ROW_BUNDLER:-}" ]; then
    gem install -q --no-document bundler -v "$ROW_BUNDLER" >/dev/null 2>&1 || { echo "[$spec] bundler $ROW_BUNDLER did not install"; continue; }
    export BUNDLER_VERSION=$ROW_BUNDLER
  fi
  case "$spec" in evalfile*|wrapper-only) printf 'source "%s"\ngem "wrapper", "1.0.0"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    *) printf 'source "%s"\ngem "%s", "%s"\n' "$SRC" "$GEM" "$VER" > Gemfile;; esac
  q bundle config set --local path vendor/bundle
  BUNDLE_FORCE_RUBY_PLATFORM=true bundle lock >/dev/null 2>&1    # a ruby-only lock
  q bundle install                                               # the prebuild
  case "$spec" in
    none) ;;
    local) q bundle config set --local force_ruby_platform true;;
    gem) printf 'source "%s"\ngem "%s", "%s", force_ruby_platform: true\n' "$SRC" "$GEM" "$VER" > Gemfile;;
    # The option in a file the Gemfile loads: always (evalfile), or under a
    # condition that is false in this run (evalfile-if; the gem is then
    # locked and loaded as `wrapper`'s dependency, without the option).
    evalfile) printf 'source "%s"\ngem "wrapper", "1.0.0"\neval_gemfile "Gemfile.musl"\n' "$SRC" > Gemfile
      printf 'gem "%s", "%s", force_ruby_platform: true\n' "$GEM" "$VER" > Gemfile.musl;;
    evalfile-if) printf 'source "%s"\ngem "wrapper", "1.0.0"\nif ENV["ROW_MUSL"]\n  eval_gemfile "Gemfile.musl"\nend\n' "$SRC" > Gemfile
      printf 'gem "%s", "%s", force_ruby_platform: true\n' "$GEM" "$VER" > Gemfile.musl;;
    wrapper-only) printf 'source "%s"\ngem "wrapper", "1.0.0"\n' "$SRC" > Gemfile;;
  esac
  inst=$(bundle install 2>&1 | grep -i "$GEM" | tr '\n' ';' | cut -c1-120)
  git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1
  sp() { case "$SRC" in https://rubygems.org*) env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@";;
         *) env SOCKET_RUBYGEMS_URL="$SRC" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@";; esac; }
  loaded() { ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts File.basename(d) + ": " + (File.read(File.join(d, "lib/#{g}.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "upstream")' 2>&1 | tail -1 | cut -c1-120; }
  copies() { ls vendor/bundle/ruby/*/gems | grep "^$GEM-" | tr '\n' ' '; }
  echo "== [$spec] Bundler $(bundle --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -1), PLATFORMS $(sed -n '/^PLATFORMS/,/^$/p' Gemfile.lock | sed 1d | tr -d ' \n'): installed $(copies)| Bundler loads $(loaded)"
  out=$(sp scan --mode hosted --yes --json $SVC 2>scan.err); sc=$?; printf '%s\n' "$out" > scan.json
  echo "  scan --mode hosted --yes: exit=$sc $(summary scan.json)"
  b=$(bundle install 2>&1); bc=$?; echo "  bundle install: exit=$bc $(printf '%s\n' "$b" | grep -i "$GEM \|error\|could not" | tr '\n' ';' | cut -c1-160)"
  echo "  installed $(copies)| Bundler loads $(loaded)"
  v=$(sp vex --product pkg:generic/app@1 -O - $SVC 2>vex.err); vc=$?
  echo "  vex: exit=$vc $(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")') $(grep -m1 'omitting' vex.err | sed 's/.*from VEX: //' | cut -c1-120)"
  out=$(sp scan --mode hosted --yes --vex "$P/scan-vex.json" --vex-product pkg:generic/app@1 $SVC 2>&1); rc=$?; printf '%s\n' "$out" > rescan.out
  doc=$([ -f scan-vex.json ] && python3 -c "import json; d=json.load(open('scan-vex.json')); print(','.join(s['status'] for s in d['statements']))" || echo 'no document')
  echo "  scan --mode hosted --yes --vex: exit=$rc $doc | $(grep -m1 -i 'already on hosted\|omitting' rescan.out | cut -c1-110) | $(grep -c 'still unpatched on disk' rescan.out) stale-install warning | $(grep -m1 'Nothing left to patch\|Patched [0-9]' rescan.out | cut -c1-60)"
  echo "  Bundler loads $(loaded)"
done
