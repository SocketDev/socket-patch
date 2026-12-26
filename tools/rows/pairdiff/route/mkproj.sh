#!/bin/bash
# mkproj.sh <label> <pnpm> <package.json text> [workspace yaml body]: a project locked by a real pnpm.
set -e
R=${ROUTE_HOME:?}; label=$1; PN=$2; pkg=$3; ws=$4
d=$R/proj/$label; [ -e $d ] && { echo "exists: $d"; exit 1; }
mkdir -p $d/proj; cd $d/proj
printf '%s' "$pkg" > package.json
[ -z "$ws" ] || printf '%b' "$ws" > pnpm-workspace.yaml
CI=1 $PN install --store-dir $d/store --config.virtualStoreType=project > $d/install.log 2>&1 || { tail -20 $d/install.log; exit 1; }
mkdir -p $d/orig && for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do [ -e $f ] && cp $f $d/orig/; done
echo "$label: $(grep -c . pnpm-lock.yaml) lock lines; $(head -1 pnpm-lock.yaml)"
