#!/bin/bash
# sweep.sh <cli> <work> <base-dir> <label> <api-url> <patch-url>: every
# command over a copy of a Bundler project whose Gemfile source carries a
# credential; reports each output or written file that holds the token.
set -u
BIN=$1; W=$2; BASE=$3; LABEL=$4; API=$5; PURL=$6; TOK=${TOK:-S3CRETTOKEN0123456789}
export HOME=$W/home GEM_HOME=$W/gemhome BUNDLE_USER_HOME=$W/bhome
unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE
SVC="--api-url $API --org nokogiri-e2e --api-token fake --patch-server-url $PURL"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 ${ROW_ENV:-} "$BIN" "$@"; }
P=$W/run-$LABEL; rm -rf "$P"; cp -a "$BASE" "$P"; cd "$P"; mkdir -p "$W/out-$LABEL"; O=$W/out-$LABEL; n=0
run() { # name, command...
  n=$((n+1)); name=$1; shift; f=$O/$(printf '%02d' $n)-$name
  sp "$@" > "$f.out" 2> "$f.err" < /dev/null; rc=$?
  hit=""; grep -q "$TOK" "$f.out" && hit="$hit STDOUT"; grep -q "$TOK" "$f.err" && hit="$hit STDERR"
  files=$(grep -rl "$TOK" . --exclude-dir=.git --exclude-dir=vendor 2>/dev/null | grep -v '^./Gemfile$' | tr '\n' ' ')
  printf '%-34s exit=%s %s%s | %s\n' "$name" "$rc" "${hit:+TOKEN in$hit }" "${files:+TOKEN in files: $files}" "$( (cat "$f.out"; cat "$f.err") | grep -v '^\s*$' | tail -1 | cut -c1-110)"
}
st() { echo "   -- git: $(git status --short | tr '\n' ';' | cut -c1-200)"; }
case "${MODE:-hosted}" in
hosted)
  run dry            scan --mode hosted --dry-run $SVC
  run dry-json       scan --mode hosted --dry-run --json $SVC
  run dry-debug      scan --mode hosted --dry-run --verbose --debug $SVC
  run scan           scan --mode hosted --yes $SVC; st
  run rescan-json    scan --mode hosted --yes --json $SVC
  run rescan-debug   scan --mode hosted --yes --verbose --debug $SVC
  bundle install > "$O/bundle.out" 2>&1; echo "   -- bundle install exit=$? $(grep -c "$TOK" "$O/bundle.out") lines with the token"
  run list           list $SVC
  run list-json      list --json $SVC
  run vex            vex --product pkg:generic/app@1 -O vex.json $SVC
  run vex-json       vex --product pkg:generic/app@1 --json $SVC
  run vendor-check   vendor --check $SVC
  run repair         repair $SVC
  run rollback-dry   rollback --dry-run $SVC
  run rollback       rollback --yes $SVC; st
  run rollback-json  rollback --yes --json $SVC
  ;;
vendored)
  run dry            scan --mode vendored --dry-run $SVC
  run scan           scan --mode vendored --yes $SVC; st
  run rescan-json    scan --mode vendored --yes --json $SVC
  run rescan-debug   scan --mode vendored --yes --verbose --debug $SVC
  run list-json      list --json $SVC
  run vex            vex --product pkg:generic/app@1 -O vex.json $SVC
  run vendor-check   vendor --check $SVC
  run check-json     vendor --check --json $SVC
  run repair         repair $SVC
  run revert-dry     vendor --revert --dry-run $SVC
  run revert         vendor --revert --yes $SVC; st
  ;;
agent)
  run scan           scan --mode agent --yes $SVC; st
  run rescan-debug   scan --mode agent --yes --verbose --debug $SVC
  run apply          apply $SVC
  run apply-json     apply --json $SVC
  run check          apply --check $SVC
  run list-json      list --json $SVC
  run vex            vex --product pkg:generic/app@1 -O vex.json $SVC
  run repair         repair $SVC
  run rollback       rollback --yes $SVC; st
  run remove         remove credgem --yes $SVC
  ;;
esac
echo "   -- files with the token at the end: $(grep -rl "$TOK" . --exclude-dir=.git 2>/dev/null | tr '\n' ' ')"
