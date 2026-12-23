#!/bin/bash
# catremove.sh <binary> <port> <work-dir> [remove|none]: #3031's sequence on a pnpm catalog workspace.
# The root declares left-pad as `catalog:` (^1.3.0 in the catalog), packages/b the plain 1.3.0. A hosted
# scan, then `pnpm remove left-pad` in packages/b, then `rollback`: is the lock what pnpm writes for the
# project as it now stands (the control: the same removal with no scan)? Needs hapi.py on <port> serving
# left-pad@1.3.0.
SP=$1; PORT=$2; W=$3; STEP=${4:-remove}; PNPM=${PNPM:-pnpm}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
mk() { rm -rf $1; mkdir -p $1/proj/packages/b; cd $1/proj
  echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"catalog:"}}' > package.json
  echo '{"name":"b","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","ms":"2.1.2"}}' > packages/b/package.json
  printf 'packages:\n  - "packages/*"\ncatalog:\n  left-pad: ^1.3.0\n' > pnpm-workspace.yaml
  $PNPM install --store-dir $1/store > $1/install.log 2>&1 || { echo "INSTALL FAILED"; tail -5 $1/install.log; exit 1; }; }
frozen() { local f=$1/$2; rm -rf $f; mkdir -p $f; tar cf - --exclude=node_modules . | (cd $f && tar xf -)
  (cd $f && $PNPM install --frozen-lockfile --store-dir $f-store > $f.log 2>&1; echo "  frozen install [$2]: exit $?  $(grep -m2 -i 'ERR_PNPM\|error' $f.log | cut -c1-220 | tr '\n' ' ')"
   for m in . packages/b; do f2=$m/node_modules/left-pad/index.js; [ -e $f2 ] && echo "    $m sees left-pad: $(grep -q 'socket-patched' $(readlink -f $f2) && echo PATCHED || echo unpatched)"; done
   cp pnpm-lock.yaml $f.before; $PNPM install --lockfile-only --store-dir $f-store > $f.lo.log 2>&1; echo "  pnpm install --lockfile-only [$2]: exit $?, the lock $(cmp -s pnpm-lock.yaml $f.before && echo 'is unchanged' || echo 'CHANGES')"; diff $f.before pnpm-lock.yaml | head -20 | sed 's/^/      /') }
# the control: the removal with no scan
mk $W/control; (cd packages/b && $PNPM remove left-pad --store-dir $W/control/store > $W/control/remove.log 2>&1; echo "control: pnpm remove in packages/b: exit $?"); cp pnpm-lock.yaml $W/control.lock
mk $W/row; cp pnpm-lock.yaml $W/row.lock0
$SP scan --mode hosted --yes --json $API > $W/row/s1.json 2> $W/row/s1.err; echo "scan --mode hosted: exit $?  $(python3 -c "
import json; e=json.load(open('$W/row/s1.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({w.get('code') for w in e.get('warnings',[])}))")"
git diff --no-index --stat $W/row.lock0 pnpm-lock.yaml | tail -1; cat pnpm-workspace.yaml | sed 's/^/    | /'
frozen $W/row f1
if [ $STEP = remove ]; then (cd packages/b && $PNPM remove left-pad --store-dir $W/row/store > $W/row/remove.log 2>&1; echo "pnpm remove left-pad in packages/b: exit $?  $(grep -m2 -i 'ERR_PNPM' $W/row/remove.log | cut -c1-200)"); fi
cp pnpm-lock.yaml $W/row.lock2
$SP rollback --yes --json $API > $W/row/u.json 2> $W/row/u.err; echo "rollback: exit $?  $(python3 -c "
import json; e=json.load(open('$W/row/u.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({w.get('code') for w in e.get('warnings',[])}))" 2>&1 | cut -c1-300)"
echo "the lock after the undo against the control's: $(cmp -s pnpm-lock.yaml $W/control.lock && echo identical || echo DIFFERS)"; diff $W/control.lock pnpm-lock.yaml | head -30 | sed 's/^/    /'
echo "pnpm-workspace.yaml after the undo:"; sed 's/^/    | /' pnpm-workspace.yaml
frozen $W/row f2
