#!/bin/bash
# usage: rule.sh <work dir> <pnpm> <label>     env: FPORT (19300)
# pnpm's own rule, no socket-patch: a package that depends on a local file through a workspace override.
#   registry   is-odd@3.0.1 from the registry, is-number overridden to a local tarball   (what vendored mode writes)
#   url        the same, is-odd from a tarball URL on another host                        (the pair neither mode creates)
# Each: `pnpm install`, then a frozen install of that lock from an empty store.
W=$1; PN=$2; LABEL=$3; FPORT=${FPORT:-19300}
mkdir -p $W/files; cd $W/files
[ -f is-odd-3.0.1.tgz ] || curl -sSfO https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz
[ -f is-number-6.0.0.tgz ] || curl -sSfO https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz
python3 -m http.server $FPORT --bind 127.0.0.1 > $W/files-$LABEL.log 2>&1 & FP=$!
sleep 1
row() { # name spec
  local d=$W/$LABEL-$1; rm -rf $d $d-fresh $d-store $d-fstore; mkdir -p $d/vendor; cp $W/files/is-number-6.0.0.tgz $d/vendor/
  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"is-odd":"%s"}}\n' "$2" > $d/package.json
  printf 'overrides:\n  is-number@6.0.0: file:./vendor/is-number-6.0.0.tgz\n' > $d/pnpm-workspace.yaml
  ( cd $d; CI=1 $PN install --store-dir $d-store --config.virtualStoreType=project > $d.install.log 2>&1; echo $? > $d.install.exit )
  mkdir -p $d-fresh; (cd $d && tar cf - --exclude=node_modules .) | (cd $d-fresh && tar xf -)
  ( cd $d-fresh; CI=1 $PN install --frozen-lockfile --store-dir $d-fstore --config.virtualStoreType=project > $d.frozen.log 2>&1; echo $? > $d.frozen.exit )
  printf '%-16s %-9s install exit %s [%s] | frozen exit %s [%s] | is-number in lock: %s\n' "$LABEL" $1 "$(cat $d.install.exit)" "$(grep -o 'ERR_PNPM_[A-Z_]*' $d.install.log | sort -u | tr '\n' ' ')" "$(cat $d.frozen.exit)" "$(grep -o 'ERR_PNPM_[A-Z_]*' $d.frozen.log | sort -u | tr '\n' ' ')" "$(grep -c 'is-number@file:' $d/pnpm-lock.yaml 2>/dev/null)"
}
row registry 3.0.1
row url http://127.0.0.1:$FPORT/is-odd-3.0.1.tgz
kill $FP 2>/dev/null; wait $FP 2>/dev/null; exit 0
