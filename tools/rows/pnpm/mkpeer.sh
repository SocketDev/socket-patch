#!/bin/bash
# usage: mkpeer.sh <label> <pnpm>     a workspace: a (react 18.2.0) and b (react 17.0.2), both use-sync-external-store 1.2.0
set -e
S=${ROWS_HOME:?}; label=$1; PN=$2
d=$S/tar/$label; rm -rf $d; mkdir -p $d/proj/packages/a $d/proj/packages/b; cd $d/proj
echo '{"name":"root","version":"1.0.0","private":true}' > package.json
printf 'packages:\n  - packages/*\n' > pnpm-workspace.yaml
echo '{"name":"a","version":"1.0.0","private":true,"dependencies":{"react":"18.2.0","use-sync-external-store":"1.2.0"}}' > packages/a/package.json
echo '{"name":"b","version":"1.0.0","private":true,"dependencies":{"react":"17.0.2","use-sync-external-store":"1.2.0"}}' > packages/b/package.json
CI=1 $PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1 || { tail -20 $d/install.log; exit 1; }
mkdir -p $d/orig/packages/a $d/orig/packages/b
for f in package.json pnpm-workspace.yaml pnpm-lock.yaml packages/a/package.json packages/b/package.json; do cp $f $d/orig/$f; done
cat pnpm-lock.yaml
ls node_modules/.pnpm
