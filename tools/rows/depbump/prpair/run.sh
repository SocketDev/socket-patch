#!/bin/bash
# run.sh <label> <binary> <work> <port> <stage.py>: every flow with one binary, in copies of <work>/orig
# under <work>/<label>; raw output in <work>/out/<label>/<flow>.<step>.{out,err,code}, trees in *.tree.
label=$1; SP=$2; W=$3; PORT=$4; STAGE=$5; HERE=$(cd "$(dirname "$0")" && pwd)
R=$W/$label; OUT=$W/out/$label; mkdir -p $R $OUT
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1 NO_PROXY=127.0.0.1,localhost NO_COLOR=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
step() { local n=$1; shift; "$@" > $OUT/$flow.$n.out 2> $OUT/$flow.$n.err; echo $? > $OUT/$flow.$n.code; }
tree() { python3 $HERE/tree.py "$2" __pycache__ > $OUT/$flow.$1.tree; }
fresh() { flow=$1; cp -a $W/orig/$2 $R/$flow; cd $R/$flow; }
reinstall() { step $1 npm ci --silent --no-audit --no-fund; }
U=a0000000-1111-4111-8111-000000000000

fresh npm-agent npm
python3 $STAGE . "$U=pkg:npm/left-pad@1.3.0=package/index.js=node_modules/left-pad/index.js=\n// socket-patched\n" > /dev/null
step 01-dry $SP apply --offline --dry-run --json; tree 01 .
step 02-apply $SP apply --offline --json; tree 02 .
step 03-list-json $SP list --json; step 04-list $SP list
step 05-vex $SP vex; step 06-vex-out $SP vex --output vex.json
step 07-apply-again $SP apply --offline --json
step 08-show $SP show pkg:npm/left-pad@1.3.0
step 09-rollback $SP rollback --offline --json; tree 09 .
step 10-apply-plain $SP apply --offline; step 11-rollback-plain $SP rollback --offline
step 12-apply-silent $SP apply --offline --silent; step 13-remove $SP remove pkg:npm/left-pad@1.3.0 --json; tree 13 .
step 14-repair $SP repair --offline --json; step 15-list-empty $SP list --json

fresh npm-scan npm
step 01-scan $SP scan --mode agent --yes --json $API; tree 01 .
step 02-vex $SP vex $API; step 03-list $SP list --json
step 04-rollback $SP rollback --yes --json $API; tree 04 .

fresh npm-vendored npm
step 01-scan $SP scan --mode vendored --yes --json $API; tree 01 .
step 02-check $SP vendor --check --json $API; reinstall 02b-ci; tree 02b .; step 03-vex $SP vex $API
step 04-rescan $SP scan --mode vendored --yes --json $API
step 05-revert $SP vendor --revert --yes --json $API; tree 05 .

fresh npm-hosted npm
step 01-scan $SP scan --mode hosted --yes --json $API; tree 01 .
reinstall 01b-ci; tree 01b .; step 02-vex $SP vex $API; step 03-rescan $SP scan --mode hosted --yes --json $API
step 04-rollback $SP rollback --yes --json $API; tree 04 .

fresh pypi-agent pypi
SITE=$(ls -d .venv/lib/*/site-packages)
python3 $STAGE . "$U=pkg:pypi/six@1.17.0=six.py=$SITE/six.py=\n# socket-patched\n" "b0000000-1111-4111-8111-000000000000=pkg:pypi/itsdangerous@2.2.0=itsdangerous/encoding.py=$SITE/itsdangerous/encoding.py=\n# socket-patched\n" > /dev/null
step 01-apply $SP apply --offline --json; tree 01 $SITE
step 02-import .venv/bin/python -c "import six, itsdangerous; print(open(six.__file__).read()[-18:])"
step 03-vex $SP vex --product pkg:generic/pair-pypi; step 04-rollback $SP rollback --offline --json; tree 04 $SITE

fresh cargo-agent cargo
export CARGO_HOME=$R/cargo-agent/home; SRC=$(ls -d $CARGO_HOME/registry/src/*/hex-0.4.3); cd app
python3 $STAGE . "$U=pkg:cargo/hex@0.4.3=src/lib.rs=$SRC/src/lib.rs=\n// socket-patched\n" > /dev/null
step 01-apply $SP apply --offline --json; tree 01 $SRC
step 02-build cargo build --offline -q; step 03-vex $SP vex
step 04-rollback $SP rollback --offline --json; tree 04 $SRC
unset CARGO_HOME

flow=cli; mkdir -p $R/cli && cd $R/cli
step 00-help $SP --help; step 00-h $SP -h; step 00-version $SP --version
for c in $($SP --help 2>/dev/null | awk '/^Commands:/{f=1;next} /^Options:/{f=0} f && NF {print $1}'); do step help-$c $SP $c --help; done
step e1 $SP nope; step e2 $SP apply --nope; step e3 $SP scan --mode nope; step e4 $SP apply --offline=maybe
step e5 $SP; step e6 $SP rollback --offline --json; step e7 $SP show; step e8 $SP remove; step e9 $SP apply --cwd /nonexistent/dir --offline --json
step e10 $SP apply --json --silent --offline; step e11 env SOCKET_OFFLINE=1 $SP apply --json; step e12 env SOCKET_OFFLINE=yes $SP apply --json; step e13 $SP apply -- extra
step e14 env COLUMNS=40 $SP apply --help; step e15 $SP help apply; step e16 $SP scan --json --yes --offline; step e17 $SP apply --ecosystems nope --offline --json
echo "ran $label: $(ls $OUT | wc -l) files"
