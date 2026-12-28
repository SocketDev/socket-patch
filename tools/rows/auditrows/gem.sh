#!/bin/bash
# gem.sh <new-work-dir> <cli> <repo> <vendored|hosted>: does `bundle-audit check` still name a gem
# after a scan pins it? One Bundler project on GEM VER (default rack 2.2.3, which has live
# advisories), installed into vendor/bundle; the audit before the scan (the control); the scan in
# <mode> against the repository's gem stand-in (../wrapgem/svc.rb over tests/nokogiri/patch_service.rb);
# `bundle install`; the audit again; `vex`.
# AUDIT_GEM_HOME and AUDIT_HOME: where `gem install bundler-audit` and `bundle-audit update` ran.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
GEM=${GEM:-rack}; VER=${VER:-2.2.3}; U=${U:-6f1e2d3c-4b5a-4978-8a6b-0c1d2e3f4a5b}
export HOME="$W/home" GEM_HOME="$W/gemhome" BUNDLE_USER_HOME="$W/bhome"; mkdir -p "$HOME" "$GEM_HOME" "$BUNDLE_USER_HOME" "$W/svc" "$W/proj"
unset BUNDLE_APP_CONFIG BUNDLE_PATH BUNDLE_GEMFILE BUNDLER_VERSION BUNDLE_WITHOUT
(cd "$W/svc" && gem fetch "$GEM" -v "$VER" >/dev/null 2>&1 && cp "$GEM-$VER.gem" "upstream-$GEM-$VER.gem") || { echo "gem fetch failed"; exit 1; }
ruby "$HERE/../wrapgem/svc.rb" "$REPO/tests/nokogiri/patch_service.rb" "$GEM" "$VER" "$U" "$W/svc" SOCKET_PATCHED > "$W/svc.out" 2> "$W/svc.err" & PID=$!; trap 'kill $PID 2>/dev/null' EXIT
for i in $(seq 1 40); do URL=$(head -1 "$W/svc.out" 2>/dev/null); [ -n "$URL" ] && break; sleep 0.5; done
[ -n "$URL" ] || { echo "the stand-in did not start: $(head -3 "$W/svc.err")"; exit 1; }
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$W/proj" $SVC > "$W/o.txt" 2> "$W/e.txt"; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - "$W/o.txt" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-700:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification'), s['vulnerability'].get('name')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
PY
grep -v '^$' "$W/e.txt" | grep -v 'api-token\|Got: fake' | head -6 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
audit() { local out rc; out=$(cd "$W/proj" && env HOME="${AUDIT_HOME:?}" GEM_HOME="${AUDIT_GEM_HOME:?}" "$AUDIT_GEM_HOME/bin/bundle-audit" check 2>&1); rc=$?
  printf '%s\n' "$out" > "$W/audit-$1.log"
  echo "  [$1] \$ bundle-audit check   exit $rc; names $GEM: $(printf '%s' "$out" | grep -c "^Name: $GEM\$") advisories; $(printf '%s' "$out" | grep -i 'vulnerabilit\|insecure\|error' | sort | uniq -c | tr -s ' ' | tr '\n' '|' | cut -c1-240)"; }
loaded() { (cd "$W/proj" && ROW_GEM=$GEM bundle exec ruby -e 'g=ENV["ROW_GEM"]; require g; d=Gem.loaded_specs[g].full_gem_path; puts Gem.loaded_specs[g].full_name + ": " + (File.read(File.join(d, "lib/#{g}.rb")).include?("SOCKET_PATCHED") ? "PATCHED" : "upstream")' 2>&1 | tail -1 | cut -c1-160); }
cd "$W/proj" && git init -q . && printf 'source "https://rubygems.org"\ngem "%s", "%s"\n' "$GEM" "$VER" > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1; printf 'vendor/bundle/\n.bundle/\n' > .gitignore
bundle install > "$W/inst.log" 2>&1; echo "== Bundler $(bundle --version | grep -o '[0-9][0-9.]*' | head -1), $GEM $VER, $MODE; bundle install exit $?; Bundler loads $(loaded)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
audit before
sp scan --mode "$MODE" --yes --json
(cd "$W/proj" && bundle install > "$W/inst2.log" 2>&1); echo "  \$ bundle install after the scan: exit $?; Bundler loads $(loaded)"
echo "  Gemfile: $(grep -n "$GEM" Gemfile | tr '\n' '|' | sed "s|$URL|<patch server>|g" | cut -c1-300)"
echo "  Gemfile.lock: $(grep -n -B4 "^    $GEM " Gemfile.lock | grep -v '^--' | tr -s ' ' | tr '\n' '|' | sed "s|$URL|<patch server>|g; s|[0-9a-f]\{40,\}|<hash>|g" | cut -c1-500)"
audit after
sp vex --product pkg:generic/app@1 -O -
