#!/bin/bash
# Row for #2526: a project main (ROWS_HOME/sp-main) already vendored over a tag, then check,
# rescan, a newer patch (hapi.py with HAPI_SEED=1 on 8474) and the revert.
# usage: vendored_before.sh <label> <socket-patch> <pnpm>
S=${ROWS_HOME:?a work directory with sp-main}; L=$1; SP=$2; PN=$3; W=$S/work/r3-$L; rm -rf $W; mkdir -p $W
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
api() { echo "--api-url http://127.0.0.1:$1 --api-token tok --org o --patch-server-url http://127.0.0.1:$1"; }
sum() { jq -c '{status, applied: .summary.applied, updated: .summary.updated, skipped: .summary.skipped, failed: .summary.failed, codes: ([.events[]? | .errorCode // empty] | unique)}' "$1" 2>/dev/null || head -c 300 "$1"; }
P=$W/p; mkdir -p $P; cd $P
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"latest"}}' > package.json
$PN install --store-dir $W/store > install.out 2>&1 || tail -3 install.out
mkdir $W/before && cp package.json pnpm-lock.yaml $W/before/
$S/sp-main scan --mode vendored --yes --json $(api 8473) --cwd $P > $W/first.json 2>/dev/null; echo "main's scan: exit $? $(sum $W/first.json)"
$SP vendor --check --json --cwd $P > $W/check.json 2>/dev/null; echo "vendor --check: exit $? $(jq -c '[.events[]?|.errorCode // .action]|unique' $W/check.json)"
$SP scan --mode vendored --yes --json $(api 8473) --cwd $P > $W/again.json 2>/dev/null; echo "rescan: exit $? $(sum $W/again.json)"
$SP scan --mode vendored --yes --json $(api 8474) --cwd $P > $W/newer.json 2>/dev/null; echo "newer patch: exit $? $(sum $W/newer.json); vendor dirs: $(ls .socket/vendor/npm 2>/dev/null | tr '\n' ' ')"
$SP vendor --revert --json --cwd $P > $W/revert.json 2>/dev/null; echo "vendor --revert: exit $? $(sum $W/revert.json)"
for f in package.json pnpm-lock.yaml; do cmp -s $f $W/before/$f && echo "$f restored byte for byte" || echo "$f DIFFERS"; done; ls pnpm-workspace.yaml .socket/vendor 2>/dev/null
