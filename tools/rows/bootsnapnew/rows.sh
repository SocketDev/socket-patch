#!/bin/bash
# rows.sh <work> <cli> <bootsnap version> [precompile]
# An agent-mode gem patch (one changed file, one file changed without its size
# changing, one added file) over a warm bootsnap cache: apply, boots, the undo,
# boots, apply again, boots. `precompile` warms with `bootsnap precompile --gemfile`
# and boots read-only (BOOTSNAP_READONLY=1) after it.
set -u
W=$1; CLI=$2; V=$3; PRE=${4:-}
HERE=$(cd "$(dirname "$0")" && pwd)
B=$W/base-$V; C=$W/cell-$V${PRE:+-pre}
[ -d "$B" ] || { echo "no base for $V: run base.sh"; exit 2; }
rm -rf "$C" "$W/home-$V"; cp -a "$B" "$C"; mkdir -p "$W/home-$V"; cd "$C" || exit 1
sed -i 's/^puts "boot ok/puts "boot ok version=#{MultiJson::VERSION}/' app.rb
G=$(ls -d vendor/bundle/ruby/*/gems/multi_json-1.15.0)
sp() { env -i PATH="$PATH" HOME="$W/home-$V" GIT_CEILING_DIRECTORIES="$W" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$CLI" "$@"; }
boots() {
  for e in production test development; do
    if [ -n "$PRE" ]; then out=$(BOOTSNAP_READONLY=1 RAILS_ENV=$e ruby app.rb 2>&1 | tail -2 | tr '\n' ' ');
    else out=$(RAILS_ENV=$e ruby app.rb 2>&1 | tail -2 | tr '\n' ' '); fi
    printf '  %-24s %-12s %s\n' "$1" "$e" "$out"
  done
}
st() { stat -c '%Y.%s' "$G/lib/multi_json.rb" "$G/lib/multi_json/version.rb" | tr '\n' ' '; }
echo "== bootsnap $V ${PRE:+(precompile, read-only boots)}"
if [ -n "$PRE" ]; then bundle exec bootsnap precompile --gemfile 2>&1 | tail -2; fi
boots "warm (before the patch)"
echo "  cache: $(find tmp/cache -type f | sed 's|tmp/cache/||' | awk -F/ '{print $1"/"$2}' | sort | uniq -c | tr '\n' ';')"
echo "  mtime.size before: $(st)"
mkdir -p "$W/after-$V/lib/multi_json"
{ echo "require 'multi_json/socket_guard'"; cat "$G/lib/multi_json.rb"; echo "module MultiJson; SOCKET_CHANGED = 1; end"; } > "$W/after-$V/lib/multi_json.rb"
sed 's/MINOR = 15 unless/MINOR = 99 unless/' "$G/lib/multi_json/version.rb" > "$W/after-$V/lib/multi_json/version.rb"
echo "module MultiJson; SOCKET_GUARD = 1; end" > "$W/after-$V/lib/multi_json/socket_guard.rb"
cp "$G/lib/multi_json.rb" "$W/after-$V/before-multi_json.rb"; cp "$G/lib/multi_json/version.rb" "$W/after-$V/before-version.rb"
python3 "$HERE/stage2.py" . pkg:gem/multi_json@1.15.0 \
  "package/lib/multi_json.rb=$W/after-$V/before-multi_json.rb=$W/after-$V/lib/multi_json.rb" \
  "package/lib/multi_json/version.rb=$W/after-$V/before-version.rb=$W/after-$V/lib/multi_json/version.rb" \
  "package/lib/multi_json/socket_guard.rb=-=$W/after-$V/lib/multi_json/socket_guard.rb"
sleep 1.1
sp apply --offline > "$W/apply-$V$PRE.out" 2>&1; echo "  apply --offline: exit $?  $(grep -i -E 'bootsnap|patched|applied' "$W/apply-$V$PRE.out" | head -3 | tr '\n' '|')"
echo "  mtime.size after apply: $(st)  same size version.rb: $(cmp -s <(wc -c < "$W/after-$V/before-version.rb") <(wc -c < "$G/lib/multi_json/version.rb") && echo yes || echo no)"
boots "after apply"
sp apply --check --offline > /dev/null 2>&1; echo "  apply --check: exit $?"
sleep 1.1
sp rollback --offline > "$W/rollback-$V$PRE.out" 2>&1; echo "  rollback --offline: exit $?"
echo "  mtime.size after rollback: $(st)"
boots "after rollback"
# the undo drops the record from the manifest, so stage it again
python3 "$HERE/stage2.py" . pkg:gem/multi_json@1.15.0 \
  "package/lib/multi_json.rb=$W/after-$V/before-multi_json.rb=$W/after-$V/lib/multi_json.rb" \
  "package/lib/multi_json/version.rb=$W/after-$V/before-version.rb=$W/after-$V/lib/multi_json/version.rb" \
  "package/lib/multi_json/socket_guard.rb=-=$W/after-$V/lib/multi_json/socket_guard.rb"
sleep 1.1
sp apply --offline > "$W/apply2-$V$PRE.out" 2>&1; echo "  apply again: exit $?  $(grep -i -E 'Summary|No patches' "$W/apply2-$V$PRE.out" | head -1)"
boots "after the second apply"
