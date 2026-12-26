#!/bin/bash
# gemext_ovl.sh <work> <cli> <stage.py> [plain|image|same]: a Bundler project (path vendor/bundle) with a native
# gem (bcrypt 3.1.20) and an agent record that changes one of its C sources.
#   plain: everything in one ordinary directory (the control)
#   image: `bundle install` runs on an overlay mount, the mount is sealed (seal.sh: what was written becomes a
#          lower layer, as after a Dockerfile RUN or in a container started from the image), then `apply`
#   same:  on the overlay mount, with no seal between the install and `apply` (one RUN)
# Needs ruby, bundler, gcc, rubygems.org; run as root (mount).
HERE=$(cd "$(dirname "$0")" && pwd); W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; STAGE=$3; HOW=${4:-plain}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
RV=$(ruby -e 'print RbConfig::CONFIG["ruby_version"]'); ARCH=$(ruby -e 'print Gem::Platform.local.to_s')
G=vendor/bundle/ruby/$RV/gems/bcrypt-3.1.20; X=vendor/bundle/ruby/$RV/extensions/$ARCH/$RV/bcrypt-3.1.20
if [ $HOW = plain ]; then R=$W/plain; rm -rf $R; mkdir -p $R; else R=$W/mnt; mountpoint -q $R && umount -l $R; rm -rf $W/st $R; $HERE/seal.sh $W/st $R || exit 1; fi
export GEM_HOME=$R/gemhome; mkdir -p $R/proj $GEM_HOME; cd $R/proj || exit 1; git init -q .
printf 'source "https://rubygems.org"\ngem "bcrypt", "3.1.20"\ngem "rack", "3.2.9"\n' > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install >/dev/null 2>&1 || { echo "bundle install failed"; exit 1; }
cd /; if [ $HOW = image ]; then $HERE/seal.sh $W/st $R || exit 1; fi; cd $R/proj || exit 1
so() { echo "    the .so under lib/ holds the patch: $(strings $R/proj/$G/lib/bcrypt_ext.so | grep -c SOCKET_PATCHED_STR); the extension dir's: $(strings $R/proj/$X/bcrypt_ext.so 2>/dev/null | grep -c SOCKET_PATCHED_STR); the C source: $(grep -c SOCKET_PATCHED_STR $R/proj/$G/ext/mri/bcrypt_ext.c)"; }
step() { echo "  \$ socket-patch $*"; $BIN "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"; python3 - $W/o.txt <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-1200:]); sys.exit()
if 'statements' in e: print('    vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, (e.get('error') or {}).get('code'))
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:400]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('message') or '')[:300]))
P
grep -v '^$' $W/e.txt | head -${ERRLINES:-3} | cut -c1-400 | sed 's/^/    stderr: /'; }
python3 $STAGE $R/proj "eeeeeeee-0000-4000-8000-0000000000b1=pkg:gem/bcrypt@3.1.20=package/ext/mri/bcrypt_ext.c=$R/proj/$G/ext/mri/bcrypt_ext.c=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null
echo "== $HOW"; so
IFS='|'; for c in ${CMDS:-apply --offline --json|apply --check --json|vex --product pkg:generic/app@1 -O -|apply --offline --json|rollback --offline --yes --json|apply --check --json}; do IFS=' '; step $c; so; [ -n "$SEAL_EACH" ] && { cd /; $HERE/seal.sh $W/st $R || exit 1; cd $R/proj || exit 1; }; done
echo "    ruby loads it: $(cd $R/proj && bundle exec ruby -e 'require "bcrypt"; print(BCrypt::Password.create("x") == "x")' 2>&1 | tail -1)"
ls -a $R/proj/$(dirname $X) 2>/dev/null | tr '\n' ' ' | sed 's/^/    extensions dir: /'; echo
cd /; [ $HOW = plain ] || umount -l $R
