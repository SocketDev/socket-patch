#!/bin/bash
# defaulthome.sh <work-dir> <cli> <layout>: which copies a local run reads when
# the project's gems live under an explicit Bundler path. Layouts: bundle
# (path = vendor/bundle, the default root) and gems (path = vendor/gems).
# Real rack 3.2.9 plus a record for the Bundler that runs, whose only copy is
# in the Ruby install's gem home. Every socket-patch run is a dry run or
# read-only: the gem home is the machine's.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; L=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export BUNDLE_USER_HOME=$W/bhome-$L; unset BUNDLE_PATH BUNDLE_APP_CONFIG GEM_HOME
P=$W/$L; rm -rf "$P" "$BUNDLE_USER_HOME"; mkdir -p "$P" "$BUNDLE_USER_HOME"; cd "$P"; git init -q .
printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile
q() { "$@" >/dev/null 2>&1; }
case $L in bundle) q bundle config set --local path vendor/bundle ;; gems) q bundle config set --local path vendor/gems ;; esac
q bundle install
bv=$(bundle exec ruby -e 'puts Bundler::VERSION'); bdir=$(bundle exec ruby -e 'puts Gem.loaded_specs["bundler"].full_gem_path')
rdir=$(bundle exec ruby -e 'puts Gem.loaded_specs["rack"].full_gem_path')
python3 "$HERE/../stage.py" "$P" \
  "eeeeeeee-0000-4000-8000-000000000002=pkg:gem/rack@3.2.9=package/lib/rack/version.rb=$rdir/lib/rack/version.rb=\n# SOCKET_PATCHED\n" \
  "eeeeeeee-0000-4000-8000-000000000003=pkg:gem/bundler@$bv=package/lib/bundler/version.rb=$bdir/lib/bundler/version.rb=\n# SOCKET_PATCHED\n" >/dev/null
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
echo "== $L: Bundler $bv loads bundler from ${bdir#$W/} and rack from ${rdir#$W/}"
a=$(sp apply --offline --dry-run 2>&1); echo "  apply --offline --dry-run: exit=$?"; printf '%s\n' "$a" | grep -v '^$' | cut -c1-300 | sed 's/^/    /' | head -12
j=$(sp apply --offline --dry-run --json 2>/dev/null); printf '%s' "$j" | python3 -c 'import json,sys
d=json.load(sys.stdin)
def walk(o,p=""):
    if isinstance(o,dict):
        if "purl" in o and ("status" in o or "errorCode" in o): print("    json:", o.get("purl"), o.get("status"), o.get("errorCode"), (o.get("path") or o.get("detail") or "")[:120])
        for k,v in o.items(): walk(v,p+"/"+k)
    elif isinstance(o,list):
        for v in o: walk(v,p)
walk(d)'
l=$(sp list 2>&1); echo "  list: exit=$?"; printf '%s\n' "$l" | grep -v '^$' | cut -c1-240 | sed 's/^/    /' | head -12
v=$(sp vex --product pkg:generic/app@1 -O - 2>$W/vex-$L.err); vc=$?
echo "  vex: exit=$vc $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+",".join(p["@id"] for p in s.get("products",[{}])[0].get("subcomponents",[])) for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; grep -v '^$' $W/vex-$L.err | cut -c1-300 | sed 's/^/    vex stderr: /' | head -6
