#!/bin/bash
# usage: mk.sh <label> <pnpm-bin> <workspace-yaml-body>   ('-' writes no pnpm-workspace.yaml: pnpm 7 and 8 then lock a single package)
set -e
S=${ROWS_HOME:?a work dir holding sp-main (and sp-old for dif.sh); projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; PN=$2; ws=$3
d=$S/tar/$label; rm -rf $d; mkdir -p $d/proj; cd $d/proj
cat > package.json <<'J'
{"name":"app","version":"1.0.0","private":true,"dependencies":{"chalk":"4.1.2","ms":"^2.1.3"}}
J
[ "$ws" = - ] || printf '%b' "$ws" > pnpm-workspace.yaml
CI=1 $PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1 || { tail -20 $d/install.log; exit 1; }
head -12 pnpm-lock.yaml 2>/dev/null || head -c 600 pnpm-lock.json 2>/dev/null || ls -la
mkdir -p $d/orig && for f in package.json pnpm-workspace.yaml pnpm-lock.yaml pnpm-lock.json; do [ -e $f ] && cp $f $d/orig/; done; true
