#!/bin/bash
# native.sh <work> <cli> <row>: a Bundler project (path vendor/bundle) with a gem RubyGems built at install
# (bcrypt 3.1.20, real), and an agent record that changes one of its C sources (staged by ../stage.py).
#   control         `apply --offline` with the source gem in the home's cache/ (as Bundler leaves it)
#   pruned-offline  the home's cache/ emptied first (what `rm -rf "${BUNDLE_PATH}"/ruby/*/cache` in a Dockerfile
#                   does), `apply --offline`: the rebuild in place, from the gem's own tree
#   pruned-online   the same with the registry in reach: the archive is downloaded
#   nocc            no compiler on PATH (a final image stage), the cache as installed, `apply --offline`
#   nocc-pruned     no compiler, the cache emptied
#   nomake          no make and no compiler
#   killed          `apply --offline` sent KILLSIG (default 9; KILLWHAT=all: with every process below it, cli:
#                   alone) once one named by KILLAT runs (default cc1|make); then THEN (apply, rollback, remove,
#                   bundle: `bundle install` first, apply-now, rollback-now, remove-now: that command before
#                   anything else, while a build the dead CLI started may still run); the tree, the check,
#                   then `apply --offline` again, the check, vex, the undo
#   killed-pruned   the same with the cache emptied (the in-place rebuild is the one killed)
# Each row ends with the undo and a diff against the install. Needs ruby, bundler, gcc, rubygems.org.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROW=${3:-control}; HERE=$(cd "$(dirname "$0")" && pwd); . $HERE/lib.sh
STAGE=${STAGE:-$HERE/../stage.py}
G=$RB/gems/bcrypt-3.1.20; X=$RB/extensions/x86_64-linux/3.3.0/bcrypt-3.1.20
if [ ! -d $W/bc-installed ]; then
  rm -rf $W/bc; mkdir -p $W/bc $GEM_HOME; cd $W/bc; git init -q .
  printf 'source "https://rubygems.org"\ngem "bcrypt", "3.1.20"\n' > Gemfile
  bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install >/dev/null 2>&1 || { echo "bundle install failed"; exit 1; }
  cp -a $W/bc $W/bc-installed
fi
# A PATH with every command of this one but the compilers (and, for nomake, make).
shim() { local d=$W/shim-$1; if [ ! -d $d ]; then mkdir -p $d; local IFS=:; for p in $PATH; do for f in "$p"/*; do [ -x "$f" ] || continue; b=$(basename "$f")
    case $b in gcc*|cc|c++|g++*|clang*|cpp|c89|c99|*-linux-gnu-gcc*|*-linux-gnu-g++*|*-linux-gnu-cpp*) continue;; esac
    if [ $1 = nomake ]; then case $b in make|gmake) continue;; esac; fi
    [ -e "$d/$b" ] || ln -s "$f" "$d/$b"; done; done; fi; echo $d; }
fresh() { rm -rf $W/bc; cp -a $W/bc-installed $W/bc; cd $W/bc
  python3 $STAGE $W/bc "eeeeeeee-0000-4000-8000-0000000000b1=pkg:gem/bcrypt@3.1.20=package/ext/mri/bcrypt_ext.c=$W/bc/$G/ext/mri/bcrypt_ext.c=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null; }
prune() { rm -rf $W/bc/$RB/cache; mkdir $W/bc/$RB/cache; }
so() { echo "    the .so under lib/ holds the patch: $(strings $W/bc/$G/lib/bcrypt_ext.so 2>/dev/null | grep -c SOCKET_PATCHED_STR); the extension dir's: $(strings $W/bc/$X/bcrypt_ext.so 2>/dev/null | grep -c SOCKET_PATCHED_STR); the C source: $(grep -c SOCKET_PATCHED_STR $W/bc/$G/ext/mri/bcrypt_ext.c)"
  echo "    bundle exec ruby: $(cd $W/bc && bundle exec ruby -e 'require "bcrypt"; puts BCrypt::Password.create("x").is_password?("x")' 2>&1 | tail -1 | cut -c1-200)"
  echo "    the home: cache/: $(ls $W/bc/$RB/cache | tr '\n' ' '); stage: $(ls -A $W/bc/$RB/.socket-patch-build 2>/dev/null | tr '\n' ' ')"; }
tree() { echo "    against the install${1:+ ($1)}:"; diff -rq $W/bc-installed $W/bc 2>&1 | grep -v '\.socket\b\|: \.socket$' | sed "s#$W/##g; s/^/      /" | head -${TREEHEAD:-14}; }
checks() { step $BIN apply --check --json; step $BIN vex --product pkg:generic/app@1 -O -; }
undo() { step $BIN rollback --offline --yes --json; so; tree; }
case $ROW in
  control)        echo "== control"; fresh; step $BIN apply --offline --json; so; checks; undo;;
  pruned-offline) echo "== the cache emptied, offline"; fresh; prune; step $BIN apply --offline --json; so; checks; undo;;
  pruned-online)  echo "== the cache emptied, the registry in reach"; fresh; prune; step $BIN apply --json; so; checks; undo;;
  nocc|nomake)    echo "== $ROW, the cache as installed"; fresh; P=$(shim $ROW); step env PATH=$P $BIN apply --offline --json; so; tree; checks
                  echo "  -- with the compiler back"; step $BIN apply --offline --json; so; checks; undo;;
  nocc-pruned)    echo "== no compiler, the cache emptied"; fresh; prune; P=$(shim nocc); step env PATH=$P $BIN apply --offline --json; so; tree; checks
                  echo "  -- with the compiler back"; step $BIN apply --offline --json; so; checks; undo;;
  killed|killed-pruned) echo "== $ROW: signal ${KILLSIG:-9} to ${KILLWHAT:-all}, then ${THEN:-apply}"; fresh; [ $ROW = killed-pruned ] && prune
    # SIGINT is ignored by a shell's background job: start the CLI with the default disposition.
    python3 -c 'import os,signal,sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])' $BIN apply --offline --json > $W/k.out 2> $W/k.err & K=$!
    kids() { local c; for c in $(ps -o pid= --ppid $1 2>/dev/null); do echo $c; kids $c; done; }
    for i in $(seq 1 3000); do ALL=$(kids $K); [ -n "$ALL" ] && ps -o comm= -p $ALL 2>/dev/null | grep -qE "^(${KILLAT:-cc1|make})$" && break; kill -0 $K 2>/dev/null || break; sleep 0.005; done
    echo "    at the signal, below the CLI: $(ps -o comm= -p $ALL 2>/dev/null | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
    if [ "${KILLWHAT:-all}" = all ]; then kill -${KILLSIG:-9} $K $ALL 2>/dev/null; else kill -${KILLSIG:-9} $K 2>/dev/null; fi; wait $K 2>/dev/null; echo "    the CLI: exit $?"; sleep ${AFTERKILL:-2}
    case "${THEN:-apply}" in apply-now|rollback-now|remove-now)
      echo "  -- ${THEN%-now} at once (below the dead CLI: $(ps -o stat=,comm= -p $ALL 2>/dev/null | tr -s ' ' | tr '\n' ';'))"
      case $THEN in apply-now) step $BIN apply --offline --json;; rollback-now) step $BIN rollback --offline --yes --json;; remove-now) step $BIN remove pkg:gem/bcrypt@3.1.20 --offline --yes --json;; esac
      echo "    right after it (below the dead CLI: $(ps -o stat=,comm= -p $ALL 2>/dev/null | tr -s ' ' | tr '\n' ';')):"; so
      for i in $(seq 1 1200); do [ -z "$(ps -o pid= -p $ALL 2>/dev/null)" ] && break; sleep 0.05; done; echo "    the dead CLI's build has ended:";; esac
    grep -v "^$" $W/k.err | tail -3 | cut -c1-500 | sed "s#$W/##g; s/^/    stderr: /"
    python3 -c 'import json,sys; e=json.load(open(sys.argv[1])); print("    stdout:", e.get("status"), [(v.get("action"), (v.get("error") or "")[:700]) for v in e.get("events",[])])' $W/k.out 2>/dev/null | sed "s#$W/##g"
    echo "    still running of them: $(ps -o stat=,comm= -p $ALL 2>/dev/null | tr -s ' ' | tr '\n' ';')"
    so; echo "    bundle exec ruby, in full:"; (cd $W/bc && bundle exec ruby -e 'require "bcrypt"' 2>&1 | head -6 | cut -c1-300 | sed "s#$W/##g; s/^/      /")
    echo "    beside the extension dir: $(ls -A $W/bc/$RB/extensions/x86_64-linux/3.3.0/ | tr '\n' ' ')"; tree "after the signal"; checks
    case ${THEN:-apply} in
      rollback-now|remove-now) tree; echo "    .socket: $(ls -A $W/bc/.socket 2>/dev/null | tr '\n' ' '); beside the extension dir: $(ls -A $W/bc/$RB/extensions/x86_64-linux/3.3.0/ | tr '\n' ' ')"
                echo "  -- the same command again"; if [ $THEN = rollback-now ]; then step $BIN rollback --offline --yes --json; else step $BIN remove pkg:gem/bcrypt@3.1.20 --offline --yes --json; fi; so; tree;;
      apply|apply-now) echo "  -- apply again"; step $BIN apply --offline --json; so; checks; undo;;
      rollback) echo "  -- rollback"; undo; echo "    beside the extension dir: $(ls -A $W/bc/$RB/extensions/x86_64-linux/3.3.0/ | tr '\n' ' ')";;
      remove)   echo "  -- remove"; step $BIN remove pkg:gem/bcrypt@3.1.20 --offline --yes --json; so; tree;;
      bundle)   echo "  -- what Bundler names: bundle install"; (cd $W/bc && bundle install 2>&1 | tail -3 | sed 's/^/    /'); so; tree "after bundle install"
                echo "    beside the extension dir: $(ls -A $W/bc/$RB/extensions/x86_64-linux/3.3.0/ | tr '\n' ' ')"; checks
                echo "  -- apply again"; step $BIN apply --offline --json; so; checks; undo; echo "    beside the extension dir: $(ls -A $W/bc/$RB/extensions/x86_64-linux/3.3.0/ | tr '\n' ' ')";;
    esac;;
esac
