#!/bin/bash
# precompiled.sh <work> <cli> <offline|online|fetched|nocc|all>: a Bundler project (path vendor/bundle) whose gem
# is a precompiled platform gem (real, from rubygems.org), and an agent record for the ruby-platform purl that
# changes one of its C sources (staged by ../stage.py). Bundler caches the platform archive only, so the source
# gem the rebuild needs is never in the home's cache/.
#   offline: `apply --offline` (the refusal and its remedy), the check, vex
#   online:  the remedy's first half: `apply` with the registry in reach; what Ruby loads; the check, vex; the undo
#   fetched: the remedy's second half: `gem fetch … --platform ruby` into the home's cache/, `apply --offline`, …
#   nocc:    `apply` with the registry in reach and no compiler on PATH (a slim image), then with it back
# The gem: GEM, V, PLAT, FILE (the C source the record changes), SO (the binary Ruby 3.3 loads, below the gem
# dir), REQ (what to require), CALL (a Ruby expression that uses the extension). Defaults: google-protobuf 4.33.6.
# For nokogiri: GEM=nokogiri V=1.18.10 FILE=ext/nokogiri/nokogiri.c SO=lib/nokogiri/3.3/nokogiri.so REQ=nokogiri
#   CALL='Nokogiri::XML("<a><b/></a>").root.children.size'
# Needs ruby, bundler, gcc, rubygems.org.
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=${3:-all}; HERE=$(cd "$(dirname "$0")" && pwd); . $HERE/lib.sh
STAGE=${STAGE:-$HERE/../stage.py}
GEM=${GEM:-google-protobuf}; V=${V:-4.33.6}; PLAT=${PLAT:-x86_64-linux-gnu}; FILE=${FILE:-ext/google/protobuf_c/protobuf.c}
SO=${SO:-lib/google/3.3/protobuf_c.so}; REQ=${REQ:-google/protobuf}; CALL=${CALL:-Google::Protobuf::DescriptorPool.new.class}
P=$W/pc-$GEM; G=$RB/gems/$GEM-$V-$PLAT; PURL=${PURL:-pkg:gem/$GEM@$V}
if [ ! -d $P-installed ]; then
  rm -rf $P; mkdir -p $P $GEM_HOME; cd $P; git init -q .
  printf 'source "https://rubygems.org"\ngem "%s", "%s"\n' $GEM $V > Gemfile
  bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install >/dev/null 2>&1 || { echo "bundle install failed"; exit 1; }
  cp -a $P $P-installed
fi
shim() { local d=$W/shim-nocc; if [ ! -d $d ]; then mkdir -p $d; local IFS=:; for p in $PATH; do for f in "$p"/*; do [ -x "$f" ] || continue; b=$(basename "$f")
    case $b in gcc*|cc|c++|g++*|clang*|cpp|c89|c99|*-linux-gnu-gcc*|*-linux-gnu-g++*|*-linux-gnu-cpp*) continue;; esac
    [ -e "$d/$b" ] || ln -s "$f" "$d/$b"; done; done; fi; echo $d; }
fresh() { rm -rf $P; cp -a $P-installed $P; cd $P
  python3 $STAGE $P "eeeeeeee-0000-4000-8000-0000000000c1=$PURL=package/$FILE=$P/$G/$FILE=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null; }
so() { echo "    the binary Ruby 3.3 loads holds the patch: $(strings $P/$G/$SO | grep -c SOCKET_PATCHED_STR); the other minors': $(for f in $P/$G/$(dirname $(dirname $SO))/3.*/$(basename $SO); do case $f in */3.3/*) ;; *) strings $f | grep -c SOCKET_PATCHED_STR;; esac; done | tr '\n' ' ')"
  echo "    bundle exec ruby: $(cd $P && bundle exec ruby -e "require '$REQ'; print $CALL, ' ', \$LOADED_FEATURES.grep(/$(basename $SO .so)\\.so/).first.to_s.sub(Dir.pwd + '/', '')" 2>&1 | tail -1 | cut -c1-260)"
  echo "    the home: cache/: $(ls $P/$RB/cache | tr '\n' ' '); gems/: $(ls $P/$RB/gems | tr '\n' ' '); stage: $(ls -A $P/$RB/.socket-patch-build 2>/dev/null | tr '\n' ' ')"; }
tree() { echo "    against the install:"; diff -rq $P-installed $P 2>&1 | grep -v '\.socket\b\|: \.socket$' | sed "s#$W/##g; s/^/      /" | head -12; }
checks() { step $BIN apply --check --json; step $BIN vex --product pkg:generic/app@1 -O -; }
undo() { step $BIN rollback --offline --yes --json; so; tree; }
timed() { local t0=$(date +%s); "$@"; echo "    ($(( $(date +%s) - t0 )) s)"; }
if [ $MODE = offline ] || [ $MODE = all ]; then echo "== offline: apply --offline"; fresh; step $BIN apply --offline --json; so; checks; fi
if [ $MODE = online ] || [ $MODE = all ]; then echo "== online: apply with the registry in reach"; fresh; timed step $BIN apply --json; so; checks; undo; fi
if [ $MODE = fetched ] || [ $MODE = all ]; then echo "== fetched: the source gem put in the home's cache/"; fresh
  (cd $W && rm -f $GEM-$V.gem && gem fetch $GEM -v $V --platform ruby 2>&1 | tail -1 | sed 's/^/    /'); cp $W/$GEM-$V.gem $P/$RB/cache/
  timed step $BIN apply --offline --json; so; checks; undo; fi
if [ $MODE = nocc ]; then echo "== nocc: the registry in reach, no compiler on PATH"; fresh; step env PATH=$(shim) $BIN apply --json; so; tree; checks
  echo "  -- with the compiler back"; step $BIN apply --json; so; checks; undo; fi
