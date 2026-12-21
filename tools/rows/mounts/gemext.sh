#!/bin/bash
# gemext.sh <work> <cli>: a Bundler project (path vendor/bundle) with a native gem (bcrypt 3.1.20), an agent
# record that changes one of its C sources (staged by ../stage.py), `apply --offline` (the extension is rebuilt
# from the home's cached source gem), then each no-op command once writable and once with vendor/bundle on a
# read-only bind mount (ro.sh), the two undos there, a writable rollback against the installed tree, and the
# `--no-gem-native-rebuild` rows (flag and variable). Needs ruby, bundler, gcc, rubygems.org; run as root.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
export GEM_HOME=$W/gemhome SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
G=vendor/bundle/ruby/3.3.0/gems/bcrypt-3.1.20; X=vendor/bundle/ruby/3.3.0/extensions/x86_64-linux/3.3.0/bcrypt-3.1.20
rm -rf $W/proj $W/proj-installed $W/proj-patched $GEM_HOME; mkdir -p $W/proj $GEM_HOME; cd $W/proj; git init -q .
printf 'source "https://rubygems.org"\ngem "bcrypt", "3.1.20"\ngem "bootsnap", "1.17.0"\ngem "rack", "3.2.9"\n' > Gemfile
bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install >/dev/null 2>&1 || { echo "bundle install failed"; exit 1; }
cp -a $W/proj $W/proj-installed
stage() { python3 $HERE/../stage.py $W/proj "eeeeeeee-0000-4000-8000-0000000000b1=pkg:gem/bcrypt@3.1.20=package/ext/mri/bcrypt_ext.c=$W/proj/$G/ext/mri/bcrypt_ext.c=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null; }
so() { echo "    the .so under lib/ holds the patch: $(strings $W/proj/$G/lib/bcrypt_ext.so | grep -c SOCKET_PATCHED_STR); the extension dir's: $(strings $W/proj/$X/bcrypt_ext.so | grep -c SOCKET_PATCHED_STR)"; }
stage; $BIN apply --offline > $W/a1.txt 2>&1; echo "first apply: exit $?"; so; cp -a $W/proj $W/proj-patched
for c in "apply --offline --json" "apply --check --json" "list --json" "vex --product pkg:generic/app@1 -O -" "repair --offline --json"; do echo "== $c"; $HERE/ro.sh $W $BIN $W/proj-patched vendor/bundle $c; done
for c in "rollback --offline --yes --json" "remove pkg:gem/bcrypt@3.1.20 --offline --yes --json"; do echo "== $c"; THEN="apply --check --json" $HERE/ro.sh $W $BIN $W/proj-patched vendor/bundle $c; done
rm -rf $W/proj; cp -a $W/proj-patched $W/proj; (cd $W/proj && $BIN rollback --offline --yes >/dev/null 2>&1; echo "== a writable rollback: exit $?"); diff -rq $W/proj-installed $W/proj | sed "s#$W/##g; s/^/    /"
step() { echo "  \$ $*"; "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"; python3 - $W/o.txt <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-300:]); sys.exit()
if 'statements' in e: print('    vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:200]))
for w in e.get('warnings',[]): print('      warning', w.get('code'))
P
grep -v '^$' $W/e.txt | head -2 | cut -c1-260 | sed 's/^/    stderr: /'; }
for how in flag variable; do
  echo "== --no-gem-native-rebuild, the $how"; rm -rf $W/proj; cp -a $W/proj-installed $W/proj; stage; cd $W/proj
  if [ $how = flag ]; then step $BIN apply --offline --json --no-gem-native-rebuild; else step env SOCKET_NO_GEM_NATIVE_REBUILD=1 $BIN apply --offline --json; fi; so
  step $BIN apply --check --json; step $BIN vex --product pkg:generic/app@1 -O -; step $BIN list --json
  step $BIN apply --offline --json; so; step $BIN apply --check --json; step $BIN vex --product pkg:generic/app@1 -O -
done
mount | grep -c "$W" | sed 's/^/mounts left: /'
