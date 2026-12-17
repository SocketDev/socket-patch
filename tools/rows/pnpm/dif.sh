#!/bin/bash
# usage: dif.sh <label> <mode>   old vs new binary, step by step
S=${ROWS_HOME:?a work dir holding sp-main (and sp-old for dif.sh); projects go under $ROWS_HOME/tar}; HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; mode=$2; d=$S/tar/$label; w=$d/dif-$mode; rm -rf $w; mkdir -p $w
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
for b in old main; do mkdir -p $w/$b; (cd $d/proj && tar cf - --exclude=node_modules .) | (cd $w/$b && tar xf -); done
api() { echo "--api-url http://127.0.0.1:$1 --api-token tok --org o --patch-server-url http://127.0.0.1:$1"; }
norm() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('NOTJSON'); sys.exit()
for k in ('durationMs','timing','timings','elapsedMs'): e.pop(k,None)
print(json.dumps(e,sort_keys=True,indent=1))" $1; }
step() { # step <name> <args...>
  local name=$1; shift
  for b in old main; do (cd $w/$b && $S/sp-$b "$@" > $w/$b.$name.json 2> $w/$b.$name.err; echo $? > $w/$b.$name.code; norm $w/$b.$name.json > $w/$b.$name.norm
    find . -type f -not -path './node_modules/*' | sort | xargs sha256sum > $w/$b.$name.tree); done
  local res="same"
  cmp -s $w/old.$name.code $w/main.$name.code || res="EXIT DIFFERS $(cat $w/old.$name.code) vs $(cat $w/main.$name.code)"
  cmp -s $w/old.$name.tree $w/main.$name.tree || res="$res; FILES DIFFER: $(diff $w/old.$name.tree $w/main.$name.tree | grep '^[<>]' | awk '{print $3}' | sort -u | tr '\n' ' ')"
  cmp -s $w/old.$name.norm $w/main.$name.norm || res="$res; ENVELOPE DIFFERS"
  echo "  $name: exit $(cat $w/main.$name.code) $(python3 -c "
import json
try:
  e=json.load(open('$w/main.$name.json')); s=e.get('summary') or {}
  print({k:v for k,v in s.items() if v not in (0,[],None) and k not in ('mode',)}, sorted(set(ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode') and ev.get('errorCode') not in ('vendor_prebuilt_downloaded',))))
except Exception as x: print('notjson')" | cut -c1-230) -> $res"
}
echo "== $label $mode"
step scan1 scan --mode $mode --yes --json $(api 8473)
step scan1b scan --mode $mode --yes --json $(api 8473)
step newer scan --mode $mode --yes --json $(api 8474)
if [ $mode = vendored ]; then step check vendor --check --json $(api 8474); step undo vendor --revert --yes --json $(api 8474); else step undo rollback --yes --json $(api 8474); fi
for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $w/main/$f || echo "  after undo $f differs from the original"; done
