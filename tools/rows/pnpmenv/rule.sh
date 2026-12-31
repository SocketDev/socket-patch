#!/bin/bash
# usage: rule.sh <work dir> <pnpm> <label>     env: FPORT (19310)
# pnpm's own rule, no socket-patch: a config dependency whose env-document entry names a tarball URL
# that is not the registry's (what hosted mode wrote before #2592).
#   control    the lock as pnpm wrote it
#   url        `tarball:` of the config dependency set to another host serving the registry's bytes
# Each: a frozen install from an empty store, a plain install, `pnpm run hello`.
W=$1; PN=$2; LABEL=$3; FPORT=${FPORT:-19310}
export CI=1
mkdir -p $W/files; cd $W/files
[ -f left-pad-1.1.3.tgz ] || curl -sSfO https://registry.npmjs.org/left-pad/-/left-pad-1.1.3.tgz
python3 -m http.server $FPORT --bind 127.0.0.1 > $W/files-$LABEL.log 2>&1 & FP=$!
sleep 1
base=$W/$LABEL-base; rm -rf $base $base-store; mkdir -p $base
printf '{"name":"app","version":"1.0.0","private":true,"scripts":{"hello":"echo hi"}}\n' > $base/package.json
( cd $base; $PN add left-pad@1.3.0 --store-dir $base-store > $base.add.log 2>&1; echo "add $?" > $base.exits
  $PN add --config left-pad@1.1.3 --store-dir $base-store > $base.addc.log 2>&1; echo "add --config $?" >> $base.exits )
row() { # name
  local d=$W/$LABEL-$1; rm -rf $d $d-store; mkdir -p $d; (cd $base && tar cf - --exclude=node_modules .) | (cd $d && tar xf -)
  if [ $1 = url ]; then
    python3 - $d/pnpm-lock.yaml http://127.0.0.1:$FPORT/left-pad-1.1.3.tgz <<'PY'
import sys,re
p,u=sys.argv[1:]; t=open(p).read()
head,sep,rest=t.partition('\n---\n')
n=re.subn(r'(left-pad@1\.1\.3:\n\s+resolution: \{integrity: [^}]+)\}', r'\1, tarball: '+u+'}', head)
assert n[1]==1, 'env entry not found'
open(p,'w').write(n[0]+sep+rest)
PY
  fi
  local out=""
  for step in "install --frozen-lockfile" "install" "run hello"; do
    ( cd $d; $PN $step --store-dir $d-store > $d.step.log 2>&1; echo $? > $d.step.exit )
    out="$out | $step: exit $(cat $d.step.exit) [$(grep -o 'ERR_PNPM_[A-Z_]*' $d.step.log | sort -u | tr '\n' ' ')]"
    cp $d.step.log "$d.$(echo $step | tr ' ' _).log"
  done
  printf '%-16s %-8s%s | env tarball lines: %s\n' "$LABEL" $1 "$out" "$(sed -n '1,/^---$/p' $d/pnpm-lock.yaml | grep -c 'tarball:')"
}
printf '%-16s base     %s\n' "$LABEL" "$(tr '\n' ' ' < $base.exits)"
row control
row url
kill $FP 2>/dev/null; wait $FP 2>/dev/null; exit 0
