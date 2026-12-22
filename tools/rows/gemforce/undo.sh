#!/bin/bash
# undo.sh <cli> <condecl work-dir> <source-url> <service-url> <project dir name> [undo ...]:
# after a condecl.sh row (its project, committed as `base` and `scanned`),
# each undo on a copy of the scanned project: what it reports, what is left
# of the scan's edits against `base`, and Bundler with the condition false
# and true. Undos: rollback, remove (of pkg:gem/demoplat@1.0.0),
# rollback-offline, remove-offline (each with --patch-server-url, so the
# stand-in's pins are known); with MODE=vendored also revert
# (`vendor --revert`) and check (`vendor --check`, which undoes nothing).
set -u
BIN=$1; W=$(cd "$2" && pwd); SRC=$3; URL=$4; PROJ=$5; shift 5
[ $# -gt 0 ] || set -- rollback remove
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
summary() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print("no envelope:", open(sys.argv[1]).read()[:160].replace("\n"," ")); sys.exit()
ev=[(v.get("action"), v.get("purl","").split("/")[-1], v.get("errorCode") or v.get("reason") or "") for v in e.get("events",[])]
print("status", e.get("status"), "| events", ev, "| warnings", [w.get("code") for w in e.get("warnings",[])], "|", (e.get("error") or {}).get("code",""))
PY
}
n=$(echo "$PROJ" | sed 's/^c\([0-9]*\)-.*/\1/')
export HOME="$W/chome$n" GEM_HOME="$W/cgemhome$n" BUNDLE_USER_HOME="$W/cbhome$n"
unset BUNDLE_FORCE_RUBY_PLATFORM BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_IGNORE_CONFIG BUNDLE_WITHOUT BUNDLE_GEMFILE BUNDLER_VERSION ROW_MUSL
sp() { env SOCKET_RUBYGEMS_URL="$SRC" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
for undo in "$@"; do
  P="$W/u-$PROJ-$undo"; rm -rf "$P"; cp -a "$W/$PROJ" "$P"; cd "$P"
  case "$undo" in
    rollback) sp rollback --yes --json $SVC > undo.json 2> undo.err; uc=$?;;
    rollback-offline) sp rollback --yes --json --offline --patch-server-url "$URL" > undo.json 2> undo.err; uc=$?;;
    remove) sp remove pkg:gem/demoplat@1.0.0 --yes --json $SVC > undo.json 2> undo.err; uc=$?;;
    remove-offline) sp remove pkg:gem/demoplat@1.0.0 --yes --json --offline --patch-server-url "$URL" > undo.json 2> undo.err; uc=$?;;
    revert) sp vendor --revert --yes --json $SVC > undo.json 2> undo.err; uc=$?;;
    check) sp vendor --check --json > undo.json 2> undo.err; uc=$?;;
    *) echo "[$undo] unknown undo"; continue;;
  esac
  echo "== [$PROJ] $undo: exit=$uc $(summary undo.json)"
  [ -s undo.err ] && echo "  stderr: $(grep -v '^$' undo.err | head -3 | cut -c1-200 | tr '\n' ';')"
  left=$(git diff base -- Gemfile Gemfile.lock Gemfile.musl 2>/dev/null | grep '^[+-][^+-]' | cut -c1-140 | tr '\n' ';')
  echo "  against base: ${left:-nothing left of the scan in Gemfile, Gemfile.lock, Gemfile.musl} | .socket: $(ls .socket 2>/dev/null | tr '\n' ' ')"
  bundle install > i.out 2>&1; ic=$?
  bundle exec ruby -e 'require "demoplat"; d=Gem.loaded_specs["demoplat"].full_gem_path; print File.read(File.join(d, "lib/demoplat.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched"' > f.out 2>&1; fc=$?
  ROW_MUSL=1 bundle install > t.out 2>&1; tc=$?
  echo "  then: bundle install exit=$ic | condition false: bundle exec exit=$fc ($(tail -1 f.out | cut -c1-70)) | condition true: bundle install exit=$tc ($(grep -m1 -i 'cannot\|complete\|error' t.out | cut -c1-110))"
done
