#!/bin/bash
# run2.sh <label> <binary> <work> <stage.py>: agent rows for a gem (vendor/bundle), a Go module (a
# read-only module cache), a Composer package and a pnpm tree, offline, in copies of <work>/orig.
label=$1; SP=$2; W=$3; STAGE=$4; HERE=$(cd "$(dirname "$0")" && pwd)
R=$W/$label; OUT=$W/out/$label; mkdir -p $R $OUT
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1 NO_PROXY=127.0.0.1,localhost NO_COLOR=1
step() { local n=$1; shift; "$@" > $OUT/$flow.$n.out 2> $OUT/$flow.$n.err; echo $? > $OUT/$flow.$n.code; }
tree() { python3 $HERE/tree.py "$2" __pycache__ > $OUT/$flow.$1.tree; }
fresh() { flow=$1; cp -a $W/orig/$2 $R/$flow; cd $R/$flow; }
U=c0000000-1111-4111-8111-000000000000
rows() { # rows <product> <tree dir> <check command...>
  local product=$1 dir=$2; shift 2
  step 01-dry $SP apply --offline --dry-run --json
  step 02-apply $SP apply --offline --json; tree 02 $dir
  step 03-check "$@"
  step 04-list $SP list --json; step 05-vex $SP vex --product $product
  step 06-again $SP apply --offline --json
  step 07-rollback $SP rollback --offline --json; tree 07 $dir
  step 08-check "$@"
}
fresh gem-agent gem
F=$(find . -name version.rb -path '*rack-3.2.9/lib/rack/*' | head -1)
python3 $STAGE . "$U=pkg:gem/rack@3.2.9=package/lib/rack/version.rb=$F=\n# SOCKET_PATCHED\n" > /dev/null
rows pkg:generic/pair-gem vendor/bundle bundle exec ruby -e 'require "rack"; f=$LOADED_FEATURES.grep(/rack\/version\.rb$/).first; puts File.read(f).include?("SOCKET_PATCHED") ? "PATCHED" : "unpatched"'

fresh go-agent go
export GOMODCACHE=$R/go-agent/modcache GOFLAGS=-mod=mod GOCACHE=$R/go-agent/gocache; cd app
python3 $STAGE . "$U=pkg:golang/rsc.io/quote@v1.5.2=${GOKEY:-quote.go}=$GOMODCACHE/rsc.io/quote@v1.5.2/quote.go=\n// SOCKET_PATCHED\n" > /dev/null
rows pkg:generic/pair-go . sh -c 'go build -o /dev/null . ; echo "build $?"; cat go.mod; grep -c SOCKET_PATCHED .socket/go-patches/rsc.io/quote@v1.5.2/quote.go 2>&1'
unset GOMODCACHE GOFLAGS GOCACHE

fresh composer-agent composer
python3 $STAGE . "$U=pkg:composer/psr/log@3.0.2=${COMPOSERKEY:-src/LoggerInterface.php}=vendor/psr/log/src/LoggerInterface.php=\n// SOCKET_PATCHED\n" > /dev/null
rows pkg:generic/pair-composer vendor sh -c 'grep -c SOCKET_PATCHED vendor/psr/log/src/LoggerInterface.php; php -r "require \"vendor/autoload.php\"; echo interface_exists(\"Psr\\\\Log\\\\LoggerInterface\") ? \"loads\" : \"missing\";"'

fresh pnpm-agent pnpm
python3 $STAGE . "$U=pkg:npm/left-pad@1.3.0=package/index.js=node_modules/left-pad/index.js=\n// socket-patched\n" > /dev/null
rows pkg:generic/pair-pnpm node_modules sh -c 'node -e "require(\"left-pad\"); console.log(require(\"fs\").readFileSync(require.resolve(\"left-pad\"),\"utf8\").includes(\"socket-patched\") ? \"PATCHED\" : \"unpatched\")"'
echo "ran2 $label"
