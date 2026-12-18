#!/bin/bash
# rows.sh <binary> <project dir of mk.sh>: a hosted scan, then each command from a fresh copy of the hosted
# project (work files under $ROWS_OUT, default ./gitcopy-out);
# prints exit code and how many output lines hold the made-up token.
set -u
BIN=$1; SRC=$2; HERE=$(cd "$(dirname "$0")" && pwd); TOOL=$(basename $SRC); TAG=$(basename $BIN)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
API="--api-url http://127.0.0.1:${PORT:-8473} --api-token tok --org o --patch-server-url http://127.0.0.1:${PORT:-8473}"
T=s3cr3tT0kenValue123; OUT=${ROWS_OUT:-$PWD/gitcopy-out}/$TAG/$TOOL; rm -rf $OUT; mkdir -p $OUT
H=$OUT/hosted; cp -r $SRC $H
(cd $H && $BIN scan --mode hosted --yes --json $API > $OUT/hosted-scan.out 2> $OUT/hosted-scan.err; echo "$TOOL | hosted scan | exit=$? stdout=$(grep -c $T $OUT/hosted-scan.out) stderr=$(grep -c $T $OUT/hosted-scan.err) | $(python3 -c "
import json,sys
e=json.load(open('$OUT/hosted-scan.out')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [w.get('code') for w in e.get('warnings',[])])" 2>&1 | cut -c1-200)")
n=0
row() { n=$((n+1)); local d=$OUT/w$n; rm -rf $d; cp -r $H $d; (cd $d && $BIN "$@" $API > $OUT/$n.out 2> $OUT/$n.err; echo "$TOOL | $* | exit=$? stdout=$(grep -c $T $OUT/$n.out) stderr=$(grep -c $T $OUT/$n.err)"); rm -rf $d; }
row scan --mode vendored --yes
row scan --mode vendored --yes --json
row scan --mode vendored --yes --dry-run
row get pkg:npm/left-pad@1.3.0 --mode vendored --yes
row vendor
row vendor --json
row vendor --dry-run
row rollback --yes
row rollback --yes --json
row rollback --yes --dry-run
row remove pkg:npm/left-pad@1.3.0 --yes
row vex
row vex --verbose
row list --json
row apply --check
row scan --mode hosted --yes
row scan --mode hosted --yes --json
row scan --mode agent --yes --dry-run
