#!/bin/bash
# Rows for #2526: a workspace with one tag, a bare-name pin over a tag, hosted then a
# takeover and an eject. usage: sides.sh <label> <socket-patch> <pnpm> (ROWS_HOME, hapi.py on 8473)
S=${ROWS_HOME:?a work directory}; L=$1; SP=$2; PN=$3; W=$S/work/r2-$L; rm -rf $W; mkdir -p $W
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:8473 --api-token tok --org o --patch-server-url http://127.0.0.1:8473"
sum() { jq -c '{status, applied: .summary.applied, failed: .summary.failed, codes: ([.events[]? | .errorCode // empty] + [.warnings[]? | .code] | unique)}' "$1" 2>/dev/null || head -c 300 "$1"; }
frozen() { # dir store
  (cd $1 && rm -rf node_modules packages/*/node_modules && $PN install --frozen-lockfile --store-dir $2 > frozen.out 2>&1; c=$?; echo "frozen exit $c $(grep -o 'ERR_PNPM_[A-Z_]*' frozen.out | head -1) $(for f in node_modules/left-pad/index.js packages/*/node_modules/left-pad/index.js; do [ -e $f ] && { grep -q socket-patched $f && echo "$f:patched" || echo "$f:unpatched"; }; done | tr '\n' ' ')"); }
fresh() { # proj -> fresh copy without node_modules
  rm -rf $1-fresh; mkdir -p $1-fresh; (cd $1 && tar cf - --exclude=node_modules --exclude='*.out' --exclude='*.json.out' . ) | (cd $1-fresh && tar xf -); }

echo "## B. workspace: packages/a declares latest, packages/b ^1.3.0"
P=$W/ws; mkdir -p $P/packages/a $P/packages/b; cd $P
echo '{"name":"ws","version":"1.0.0","private":true}' > package.json
printf 'packages:\n  - packages/*\n' > pnpm-workspace.yaml
echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"latest"}}' > packages/a/package.json
echo '{"name":"b","version":"1.0.0","dependencies":{"left-pad":"^1.3.0"}}' > packages/b/package.json
$PN install --store-dir $W/ws-store > install.out 2>&1 || tail -3 install.out
cp pnpm-lock.yaml $W/ws-lock.before
$SP scan --mode vendored --yes --json $API --cwd $P > $W/ws-scan.json 2>$W/ws-scan.err; echo "scan exit $? $(sum $W/ws-scan.json)"
jq -r '.events[]? | select(.errorCode=="vendor_lock_entry_unsupported") | .error' $W/ws-scan.json | cut -c1-140
cmp -s pnpm-lock.yaml $W/ws-lock.before && echo "lock untouched" || echo "lock changed"; ls -d .socket/vendor 2>/dev/null
fresh $P; frozen $P-fresh $W/ws-fstore

echo "## C. the project's own bare-name pin over a tag"
P=$W/pin; mkdir -p $P; cd $P
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"latest"},"pnpm":{"overrides":{"left-pad":"1.3.0"}}}' > package.json
$PN install --store-dir $W/pin-store > install.out 2>&1 || tail -3 install.out
$SP scan --mode vendored --yes --json $API --cwd $P > $W/pin-scan.json 2>$W/pin-scan.err; echo "scan exit $? $(sum $W/pin-scan.json)"
frozen $P $W/pin-hstore

echo "## D. hosted, then a takeover by vendored mode (dry, wet), then vendor (eject)"
P=$W/host; mkdir -p $P; cd $P
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"latest"}}' > package.json
$PN install --store-dir $W/host-store > install.out 2>&1 || tail -3 install.out
$SP scan --mode hosted --yes --json $API --cwd $P > $W/host-scan.json 2>$W/host-scan.err; echo "hosted scan exit $? $(sum $W/host-scan.json)"
tar cf $W/host.tar --exclude=node_modules .
$SP scan --mode vendored --dry-run --json $API --cwd $P > $W/host-dry.json 2>$W/host-dry.err; echo "vendored dry run exit $? $(sum $W/host-dry.json) $(jq -c '[.events[]?|{action,errorCode}]' $W/host-dry.json | cut -c1-200)"
tar cf $W/host2.tar --exclude=node_modules .; cmp -s $W/host.tar $W/host2.tar && echo "dry run wrote nothing" || echo "dry run CHANGED files"
$SP scan --mode vendored --yes --json $API --cwd $P > $W/host-take.json 2>$W/host-take.err; echo "vendored scan exit $? $(sum $W/host-take.json)"
tar cf $W/host3.tar --exclude=node_modules .; cmp -s $W/host.tar $W/host3.tar && echo "takeover wrote nothing: still hosted" || { echo "takeover changed:"; mkdir -p $W/h1 $W/h3; tar xf $W/host.tar -C $W/h1; tar xf $W/host3.tar -C $W/h3; diff -rq $W/h1 $W/h3 | head -8; }
fresh $P; frozen $P-fresh $W/host-fstore
$SP vendor --json $API --vendor-url http://127.0.0.1:8473 --cwd $P > $W/host-eject.json 2>$W/host-eject.err; echo "vendor (eject) exit $? $(sum $W/host-eject.json) $(head -c 200 $W/host-eject.err)"
tar cf $W/host4.tar --exclude=node_modules .; cmp -s $W/host.tar $W/host4.tar && echo "eject wrote nothing: still hosted" || { echo "eject changed:"; mkdir -p $W/h4; tar xf $W/host4.tar -C $W/h4; diff -rq $W/h1 $W/h4 2>/dev/null | head -8; }
fresh $P; frozen $P-fresh $W/host-fstore2
