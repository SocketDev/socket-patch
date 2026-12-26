#!/bin/bash
# gemhosted_ovl.sh <work> <cli> <url> [plain|image|same]: a Bundler project (path vendor/bundle) with rack 3.2.9
# installed, then `scan --mode hosted --yes` against the repository's gem stand-in (../wrapgem/svc.rb prints
# <url>): the scan's stale-install refresh swaps the installed gem's directory for the patched build.
#   plain: one ordinary directory; image: the install is a lower overlay layer (seal.sh) when the scan runs;
#   same: on the overlay, no seal. Then a frozen install, the build Bundler loads, `vex`, and the undo.
HERE=$(cd "$(dirname "$0")" && pwd); W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; URL=$3; HOW=${4:-plain}
if [ $HOW = plain ]; then R=$W/plain; rm -rf $R; mkdir -p $R; else R=$W/mnt; mountpoint -q $R && umount -l $R; rm -rf $W/st $R; $HERE/seal.sh $W/st $R || exit 1; fi
export GEM_HOME=$R/gemhome BUNDLE_USER_HOME=$R/bhome RR=$R; unset BUNDLE_APP_CONFIG
mountpoint -q $R || [ $HOW = plain ] || { echo "no mount"; exit 1; }; P=$R/proj; mkdir -p "$P" "$GEM_HOME" "$BUNDLE_USER_HOME"; cd "$P" || exit 1; git init -q .
printf 'source "https://rubygems.org"\ngem "rack", "3.2.9"\n' > Gemfile
q() { "$@" >/dev/null 2>&1; }
q bundle config set --local path vendor/bundle; q bundle install
git add -A >/dev/null 2>&1; git -c user.name=r -c user.email=r@example.invalid commit -qm base >/dev/null 2>&1
cd /; if [ $HOW = image ]; then $HERE/seal.sh $W/st $R || exit 1; fi; cd $P || exit 1
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
loaded() { bundle exec ruby -e 'require "rack"; s=Gem.loaded_specs["rack"]; f=File.join(s.full_gem_path,"lib/rack.rb"); puts "#{s.full_gem_path.sub(ENV["RR"]+"/","")}: #{File.read(f).include?("socket-patched") ? "PATCHED" : "upstream"}"' 2>&1 | tail -1; }
show() { python3 -c '
import json,sys
raw=sys.stdin.read()
try: e=json.loads(raw)
except Exception: print("    "+raw.strip()[-900:]); sys.exit()
print("   ", e.get("status"), {k:v for k,v in (e.get("summary") or {}).items() if v}, (e.get("error") or {}).get("code"))
for ev in e.get("events",[]): print("     ", ev.get("purl"), ev.get("action"), ev.get("errorCode"), repr((ev.get("error") or ev.get("reason") or "")[:300]))
for w in e.get("warnings",[]): print("      warning", w.get("code"), repr((w.get("message") or "")[:700]))
'; }
echo "== $HOW: before the scan Bundler loads $(loaded)"
sp scan --mode hosted --yes --json $SVC > $W/o.txt 2> $W/e.txt; echo "  scan --mode hosted --yes --json: exit=$?"; show < $W/o.txt; grep -v '^$' $W/e.txt | head -4 | cut -c1-300 | sed 's/^/    stderr: /'
if [ -n "$REMEDY" ]; then sp scan --mode hosted --yes $SVC > $W/o2.txt 2>&1; echo "  scan again (the first remedy): exit=$? $(grep -c 'Not refreshed' $W/o2.txt) 'Not refreshed' line(s)"; r=$(grep -o 'run `rm -f [^`]*`' $W/o2.txt | head -1 | sed 's/^run `//; s/`$//'); echo "  the second remedy: $r"; out=$(sh -c "$r" 2>&1); echo "    exit=$? $(printf '%s' "$out" | tail -1 | cut -c1-160)"; fi
f=$(BUNDLE_FROZEN=true bundle install 2>&1); echo "  BUNDLE_FROZEN=true bundle install: exit=$? $(printf '%s\n' "$f" | tail -1 | cut -c1-120)"
echo "  Bundler loads $(loaded)"
v=$(sp vex --product pkg:generic/app@1 -O - $SVC 2>$W/vex.err); vc=$?
echo "  vex: exit=$vc $(printf '%s' "$v" | python3 -c 'import json,sys
try: print(",".join(s["status"] for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")') $(grep -m1 -i 'warning\|error' $W/vex.err | cut -c1-300)"
[ -n "$SEAL_EACH" ] && { cd /; $HERE/seal.sh $W/st $R || exit 1; cd $P || exit 1; }
sp scan --mode hosted --yes $SVC > $W/o.txt 2>&1; echo "  rescan (plain output): exit=$?"; grep -v '^$' $W/o.txt | tail -6 | cut -c1-400 | sed 's/^/    /'
sp rollback --yes --json $SVC > $W/o.txt 2> $W/e.txt; echo "  rollback --yes --json: exit=$?"; show < $W/o.txt; grep -v '^$' $W/e.txt | head -4 | cut -c1-300 | sed 's/^/    stderr: /'
echo "  Bundler loads $(loaded)"; git status --short | head -5 | sed 's/^/    git: /'
ls -a $P/vendor/bundle/ruby/*/ | tr '\n' ' ' | sed 's/^/    home: /'; echo
cd /; [ $HOW = plain ] || umount -l $R
