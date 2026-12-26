#!/bin/bash
# drop_patch.sh <pnpm> <work>: a real pnpm project that patches left-pad@1.3.0 itself (`pnpm patch`,
# `pnpm patch-commit`), then drops the patch (`pnpm patch-remove`). pnpm keeps the `_patch_hash=` entry,
# linked by nothing. Prints `apply` before and after the drop, `apply --check`, `vex`, the undo, and what
# clears the entry. Needs R, T, BIN as lib.sh says; a store of its own (npm_config_store_dir).
set -u; PNPM=$1; W=$2; . "$(dirname "$0")/lib.sh"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 npm_config_store_dir=$W/store
rm -rf $W/proj $W/edit; mkdir -p $W/proj; cd $W/proj
echo '{"name":"rowproj","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","ms":"2.1.3"}}' > package.json
$PNPM install >/dev/null 2>&1
$PNPM patch left-pad@1.3.0 --edit-dir $W/edit >/dev/null 2>&1; printf '\n// the project own fix\n' >> $W/edit/index.js
$PNPM patch-commit $W/edit >/dev/null 2>&1
stage $W/proj
echo "### the project's patch is live"; ($BIN apply --offline; echo "exit $?") 2>&1 | tail -4
$PNPM patch-remove left-pad@1.3.0 >/dev/null 2>&1; $PNPM install --no-frozen-lockfile >/dev/null 2>&1
echo "### dropped: entries"; ls node_modules/.pnpm | grep left-pad; echo "links to the old entry: $(find node_modules -lname '*patch_hash*' | wc -l)"
echo "### apply"; ($BIN apply --offline; echo "exit $?") 2>&1 | tail -6
echo "### apply --check"; ($BIN apply --check; echo "exit $?") 2>&1 | tail -2
echo "### vex"; ($BIN vex --offline -O $W/vex.json --product pkg:generic/project; echo "exit $?") 2>&1 | tail -2
for how in "$PNPM install" "$PNPM install --force" "env CI=true $PNPM prune" "$BIN apply --offline --force"; do
  rm -rf $W/t; cp -a $W/proj $W/t; (cd $W/t && $how >/dev/null 2>&1; printf '%-40s entries %s; apply exit ' "${how##*/}" "$(ls node_modules/.pnpm | grep -c left-pad)"; $BIN apply --offline >/dev/null 2>&1; echo $?)
done
rm -rf $W/t; cp -a $W/proj $W/t; echo "### rollback"; (cd $W/t && $BIN rollback --offline; echo "exit $?") 2>&1 | tail -9
