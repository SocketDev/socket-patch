#!/bin/bash
# gem.sh <new-work-dir> <cli> <repo> <vendored|hosted>: the documented `trivy fs --vex
# socket.vex.json --show-suppressed .` over a Bundler project. rack 2.2.3 installed into
# vendor/bundle; Trivy before; the scan in <mode> against the repository's gem stand-in
# (../wrapgem/svc.rb), whose record claims rack's GHSA-wq4h-7r42-5hrr (CVE-2022-30123; SVC_VULNS);
# `bundle install`; Trivy again; `socket-patch vex --output socket.vex.json`; Trivy with the
# document. TRIVY, TRIVY_CACHE as tv.sh. Refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/lib.sh"
GEM=${GEM:-rack}; VER=${VER:-2.2.3}; U=${U:-6f1e2d3c-4b5a-4978-8a6b-0c1d2e3f4a5b}
export SVC_VULNS=${SVC_VULNS:-'{"GHSA-wq4h-7r42-5hrr":{"cves":["CVE-2022-30123"],"summary":"s","severity":"critical","description":"d"}}'}
export HOME="$W/home" GEM_HOME="$W/gemhome" BUNDLE_USER_HOME="$W/bhome"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME" "$W/svc" "$W/proj"
unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE BUNDLER_VERSION BUNDLE_WITHOUT
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
(cd "$W/svc" && gem fetch "$GEM" -v "$VER" >/dev/null 2>&1 && cp "$GEM-$VER.gem" "upstream-$GEM-$VER.gem") || { echo "gem fetch failed"; exit 1; }
ruby "$HERE/../wrapgem/svc.rb" "$REPO/tests/nokogiri/patch_service.rb" "$GEM" "$VER" "$U" "$W/svc" SOCKET_PATCHED > "$W/svc.out" 2> "$W/svc.err" & PID=$!; trap 'kill $PID 2>/dev/null' EXIT
for i in $(seq 1 40); do URL=$(head -1 "$W/svc.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.5; done
[ -n "$URL" ] || { echo "the stand-in did not start: $(head -3 "$W/svc.err")"; exit 1; }
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
SPENV="SOCKET_API_URL=$URL SOCKET_ORG_SLUG=nokogiri-e2e SOCKET_API_TOKEN=fake SOCKET_PATCH_SERVER_URL=$URL"
loaded() { (cd "$W/proj" && ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts Gem.loaded_specs[g].full_name + ": " + (File.read(File.join(d, "lib/#{g}.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "upstream")' 2>&1 | tail -1 | cut -c1-160); }
cd "$W/proj" && git init -q . && printf 'source "https://rubygems.org"\ngem "%s", "%s"\n' "$GEM" "$VER" > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1; printf 'vendor/bundle/\n.bundle/\n' > .gitignore
bundle install > "$W/inst.log" 2>&1; echo "== Bundler $(bundle --version | grep -o '[0-9][0-9.]*' | head -1), $("$TRIVY" --version | head -1), $GEM $VER, $MODE; bundle install exit $?; Bundler loads $(loaded)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
"$TV" before "$W/proj" | grep -v 'REPORTED' ; echo "      (before: the advisory the record claims is reported: $("$TRIVY" fs --cache-dir "$TRIVY_CACHE" --skip-db-update --offline-scan --skip-version-check --quiet --scanners vuln --format json "$W/proj" 2>/dev/null | grep -c '"VulnerabilityID": "CVE-2022-30123"'))"
"$BIN" scan --mode "$MODE" --yes --json --cwd "$W/proj" $SVC > "$W/o.txt" 2> "$W/e.txt"; echo "  \$ socket-patch scan --mode $MODE --yes   exit $?; $(python3 -c "
import json,sys; e=json.load(open(sys.argv[1])); print(e.get('status'), [(ev.get('action'), ev.get('errorCode')) for ev in e.get('events',[])], [w.get('code') for w in e.get('warnings',[])])" "$W/o.txt" 2>&1 | cut -c1-300)"
(cd "$W/proj" && bundle install > "$W/inst2.log" 2>&1); echo "  \$ bundle install after the scan: exit $?; Bundler loads $(loaded)"
echo "  Gemfile.lock: $(grep -n -B4 "^    $GEM " Gemfile.lock | grep -v '^--' | tr -s ' ' | tr '\n' '|' | sed "s|$URL|<patch server>|g; s|[0-9a-f]\{40,\}|<hash>|g" | cut -c1-400)"
after after "$W/proj" | awk '/REPORTED/ && !/CVE-2022-30123/ { next } { print }' # the count lines say how many more are reported
