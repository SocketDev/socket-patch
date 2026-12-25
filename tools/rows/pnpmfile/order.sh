#!/bin/bash
# usage: order.sh <label> <none|pnpmfile|ext|patched|all>
#   env: ROWS_HOME (holds sp-main and hapi.py), PORT (8488)
# Where a vendored scan puts the `overrides:` section of a pnpm 9.0 lock that holds a key pnpm writes
# between `overrides` and `importers`, and what pnpm does to that lock the next time it writes it.
#   none:     no such key (the control)
#   pnpmfile: a `.pnpmfile.cjs`                      -> pnpmfileChecksum
#   ext:      `packageExtensions` in the workspace   -> packageExtensionsChecksum
#   patched:  a `pnpm patch` of another package      -> patchedDependencies
#   all:      the three together
# hapi.py offers a patch of ms@2.1.3; the project depends on ms@2.1.3 and is-number@7.0.0.
# PM=1 pins the pnpm on PATH in `packageManager` (pnpm 12 then writes a two-document lock);
# SHOW=<n> prints the first n lines of each lock diff.
S=${ROWS_HOME:?}; label=$1; shape=$2; PORT=${PORT:-8488}
w=$S/pnpmorder/$label-$shape; rm -rf $w; mkdir -p $w/A $w/home $w/store
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 HOME=$w/home NO_PROXY=127.0.0.1,localhost \
  npm_config_store_dir=$w/store CI=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
python3 $S/hapi.py $PORT $w/hapi.log ms@2.1.3 > $w/hapi.out 2>&1 & hpid=$!
trap 'kill $hpid 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -s -o /dev/null --noproxy '*' http://127.0.0.1:$PORT/ && break; sleep 1; done
cd $w/A
printf '{"name":"app","version":"1.0.0","private":true,%s"dependencies":{"ms":"2.1.3","is-number":"7.0.0"}}\n' "${PM:+\"packageManager\":\"pnpm@$(pnpm --version)\",}" > package.json
printf 'node_modules\n' > .gitignore
case $shape in pnpmfile|all) printf 'module.exports = { hooks: { readPackage(pkg) { return pkg; } } };\n' > .pnpmfile.cjs;; esac
case $shape in ext|all) printf 'packages:\n  - .\npackageExtensions:\n  is-number@7:\n    peerDependenciesMeta:\n      left-pad:\n        optional: true\n' > pnpm-workspace.yaml;; esac
pnpm install > $w/mk.log 2>&1; rc=$?
case $shape in patched|all) pnpm patch is-number@7.0.0 --edit-dir $w/edit > $w/patch.log 2>&1; echo "// local" >> $w/edit/index.js; pnpm patch-commit $w/edit > $w/commit.log 2>&1 || echo "  pnpm patch-commit FAILED";; esac
echo "== $label: pnpm $(pnpm --version), $shape; first install: exit $rc"
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init; cp pnpm-lock.yaml $w/orig.lock
keys() { grep -o '^[a-zA-Z][a-zA-Z]*' $1 | tr '\n' ' '; }
ms() { local f=node_modules/ms/index.js; [ -f $f ] && { head -1 $f | grep -q socket-patched && echo PATCHED || echo upstream; } || echo "NOT INSTALLED"; }
echo "    pnpm's lock, top-level keys:   $(keys pnpm-lock.yaml)"
$SP scan --mode vendored --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan --mode vendored: exit $? $(python3 -c "
import json; e=json.load(open('$w/scan.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded'}), sorted({x.get('code') for x in e.get('warnings',[])}))")"
echo "    the scan's lock, top-level keys: $(keys pnpm-lock.yaml)"
cp pnpm-lock.yaml $w/scanned.lock; git add -A; git -c user.email=a@b -c user.name=a commit -qm scan
rm -rf node_modules; pnpm install --frozen-lockfile > $w/frozen.log 2>&1; echo "    frozen install: exit $?  ms: $(ms)  lock: $(cmp -s pnpm-lock.yaml $w/scanned.lock && echo unchanged || echo CHANGED)"
again() { # again <what> <command...>: on a fresh copy of the scanned project
  local what=$1; shift; rm -rf $w/B; cp -r $w/A $w/B; cd $w/B; "$@" > $w/again.log 2>&1; local rc=$?
  printf '    %-34s exit %s  ms: %s  lock: %s\n' "$what" $rc "$(ms)" "$(cmp -s pnpm-lock.yaml $w/scanned.lock && echo "the scan's, byte for byte" || echo "CHANGED; keys: $(keys pnpm-lock.yaml)")"
  [ -n "$SHOW" ] && ! cmp -s pnpm-lock.yaml $w/scanned.lock && diff $w/scanned.lock pnpm-lock.yaml | sed 's/^/        /' | head -${SHOW}
  cd $w/A; }
again "pnpm install" pnpm install --no-frozen-lockfile
again "pnpm install --lockfile-only" pnpm install --lockfile-only
again "pnpm install --fix-lockfile" pnpm install --fix-lockfile
again "pnpm dedupe" pnpm dedupe
again "pnpm add has-flag@4.0.0" pnpm add has-flag@4.0.0
again "pnpm update" pnpm update
$SP vendor --check --json $API > $w/check.json 2>&1; echo "    vendor --check: exit $?"
$SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; echo "  vendor --revert: exit $?  lock: $(cmp -s pnpm-lock.yaml $w/orig.lock && echo 'the original, byte for byte' || echo DIFFERS)  left: $(git status --porcelain | tr '\n' ';' | cut -c1-200)"
