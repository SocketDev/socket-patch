#!/bin/bash
# mirror.sh <work> <cli> <port> <dir of real .gem files>: the precompiled gem of precompiled.sh installed from a
# gem server of the project's own (a local compact index over the real archives: the platform gem, its source
# gem, bigdecimal, rake), so the lock's `remote:` is not rubygems.org and nothing is downloaded for the gem.
#   1. `apply` as it is: the refusal and its remedy
#   2. `apply` with SOCKET_RUBYGEMS_URL naming the server (the remedy's mirror clause, which the message prints
#      for an https server only): plain, with a trailing slash, with a credential
#   3. the check, vex, what Ruby loads, the undo; what the server was asked
# Needs ruby, bundler, gcc, rubygems.org (for rubygems-generate_index, once).
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; GEMS=$4; HERE=$(cd "$(dirname "$0")" && pwd); . $HERE/lib.sh
STAGE=${STAGE:-$HERE/../stage.py}; export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
GEM=google-protobuf; V=4.33.6; PLAT=x86_64-linux-gnu; G=$RB/gems/$GEM-$V-$PLAT; SO=$G/lib/google/3.3/protobuf_c.so; P=$W/mp; M=http://127.0.0.1:$PORT
if [ ! -d $W/repo/info ]; then mkdir -p $W/repo/gems $W/toolhome; cp $GEMS/*.gem $W/repo/gems/
  GEM_HOME=$W/toolhome gem install -q --no-document rubygems-generate_index >/dev/null 2>&1
  GEM_HOME=$W/toolhome GEM_PATH=$W/toolhome gem generate_index -d $W/repo >/dev/null 2>&1 || { echo "generate_index failed"; exit 1; }; fi
( cd $W/repo && exec python3 -m http.server $PORT --bind 127.0.0.1 > /dev/null 2> $W/mirror.log < /dev/null ) & MPID=$!
trap 'kill $MPID 2>/dev/null' EXIT; for i in $(seq 50); do curl -s -o /dev/null $M/versions && break; sleep 0.1; done
if [ ! -d $P-installed ]; then rm -rf $P; mkdir -p $P $GEM_HOME; cd $P; git init -q .
  printf 'source "%s"\ngem "%s", "%s"\n' $M $GEM $V > Gemfile
  bundle config set --local path vendor/bundle >/dev/null 2>&1; bundle install > $W/bundle.log 2>&1 || { echo "bundle install failed"; tail -5 $W/bundle.log; exit 1; }
  cp -a $P $P-installed; fi
echo "    the lock's remote: $(grep 'remote:' $P-installed/Gemfile.lock | tr -s ' '); installed: $(ls $P-installed/$RB/gems | tr '\n' ' '); cache/: $(ls $P-installed/$RB/cache | tr '\n' ' ')"
fresh() { rm -rf $P; cp -a $P-installed $P; cd $P; : > $W/mirror.log
  python3 $STAGE $P "eeeeeeee-0000-4000-8000-0000000000c1=pkg:gem/$GEM@$V=package/ext/google/protobuf_c/protobuf.c=$P/$G/ext/google/protobuf_c/protobuf.c=\nconst char socket_patched_marker[] = \"SOCKET_PATCHED_STR\";\n" >/dev/null; }
so() { echo "    the binary Ruby 3.3 loads holds the patch: $(strings $P/$SO | grep -c SOCKET_PATCHED_STR)"
  echo "    bundle exec ruby: $(cd $P && bundle exec ruby -e "require 'google/protobuf'; print Google::Protobuf::DescriptorPool.new.class" 2>&1 | tail -1 | cut -c1-200)"
  echo "    the server was asked: $(grep -a -o '"GET [^"]*" [0-9]*' $W/mirror.log | sed 's/ HTTP\/1.1"//; s/"GET //' | tr '\n' ';')"; }
tree() { echo "    against the install:"; diff -rq $P-installed $P 2>&1 | grep -v '\.socket\b\|: \.socket$' | sed "s#$W/##g; s/^/      /" | head -8; }
checks() { step $BIN apply --check --json; step $BIN vex --product pkg:generic/app@1 -O -; }
echo "== no variable"; fresh; step $BIN apply --json; so; tree
for u in "$M" "$M/" "http://bot:s3cr3t-tok@127.0.0.1:$PORT"; do echo "== SOCKET_RUBYGEMS_URL=$u"; fresh
  step env SOCKET_RUBYGEMS_URL="$u" $BIN apply --json; so; grep -c 's3cr3t' $W/o.txt $W/e.txt | tr '\n' ' ' | sed 's/^/    the credential in the output: /'; echo
  checks; step $BIN rollback --offline --yes --json; so; tree; done
