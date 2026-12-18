#!/bin/bash
# usage: undox.sh <label> <seq-dir> <port> <pkg>...   env: BINS (sp-main), DEP, PARENT, REST
# After seqx.sh: #2960's row on one npm-family project (npm*, yarn1*, berry*, bun* by its label). From the
# seq-dir's proj-at-newer (a newer patch of every release), with each binary in $BINS: `remove` of the dependent
# alone, a frozen install in a fresh copy, `vendor --check`, then `remove` of the dependency, then
# `vendor --revert` for the rest, the files compared with orig and a last frozen install. Then the other order:
# the dependency first. Starts its own hapi.py (HAPI_SEED=1) on <port>.
R=${ROWS_HOME:?a work dir}; HERE=$(cd "$(dirname "$0")" && pwd); YBJS=${YARN_BERRY:-$R/tools/node_modules/@yarnpkg/cli-dist/bin/yarn.js}
label=$1; seq=$2; PORT=$3; shift 3; PKGS="$@"; BINS=${BINS:-sp-main}; DEP=${DEP:-pkg:npm/has-flag@4.0.0}; PARENT=${PARENT:-pkg:npm/supports-color@7.2.0}
d=$R/proj/$label; NEWER=$d/$seq/proj-at-newer; W=$d/undo-$PORT; rm -rf $W; mkdir -p $W
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
YB="node $YBJS"; [[ $label == berry* ]] && export HAPI_BERRY=$YBJS
HAPI_SEED=1 python3 $HERE/hapi.py $PORT $W/hapi.log $PKGS > $W/hapi.out 2>&1 & HPID=$!
for i in $(seq 240); do [ "$(wc -l < $W/hapi.out)" -ge $(echo $PKGS | wc -w) ] && break; sleep 0.5; done; sleep 1
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json',x, open('$1').read()[:300]); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') not in (None,'vendor_prebuilt_downloaded','already_vendored','vendor_stale_artifact_removed','vendor_check_ok'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:260])
"; }
left() { echo "    files: $(for f in $(cd $d/orig && find . -type f | sort); do cmp -s $d/orig/$f $f || echo -n "$f DIFFERS; "; done) .socket: $(find .socket -type f 2>/dev/null | sed 's#^.socket/##' | grep -v '\.git' | tr '\n' ' ')"
  echo "    lines naming a uuid no ledger entry holds: $(python3 - <<'P'
import json,os,re
held=set()
try:
    st=json.load(open('.socket/vendor/state.json'))
    held={m.lower() for m in re.findall(r'[0-9a-f]{8}-1111-4111-8111-[0-9a-f]{12}', json.dumps(st))}
except Exception: pass
n=0
for f in ('package.json','package-lock.json','yarn.lock','bun.lock','.yarnrc.yml','.npmrc'):
    if not os.path.exists(f): continue
    for i,l in enumerate(open(f),1):
        for u in re.findall(r'[0-9a-f]{8}-1111-4111-8111-[0-9a-f]{12}', l):
            if u.lower() not in held: n+=1; print(f'\n      {f}:{i}: {l.strip()[:200]}',end='')
print('' if n else 'none')
P
)"; }
run() { local bin=$1 name=$2; shift 2; $R/$bin "$@" --json $API > $W/$name.json 2>$W/$name.err; echo "   [$bin] $* -> exit $?"; summ $W/$name.json; left; }
install() { case $label in
  npm*) npm ci --no-audit --no-fund --cache $1-cache ;;
  yarn1*) yarn install --frozen-lockfile --cache-folder $1-cache ;;
  berry*) YARN_CACHE_FOLDER=$1-cache YARN_ENABLE_GLOBAL_CACHE=false $YB install --immutable ;;
  bun*) BUN_INSTALL_CACHE_DIR=$1-cache bun install --frozen-lockfile ;;
  esac; }
frozen() { rm -rf $W/fz $W/fz-cache; mkdir $W/fz; (tar cf - --exclude=node_modules --exclude=.yarn/cache --exclude=.yarn/install-state.gz . | (cd $W/fz && tar xf -))
  (cd $W/fz && install $W/fz > $W/fz-$1.log 2>&1; echo "    frozen install: exit $?"; grep -m3 -i 'error\|YN0028\|YN0018\|YN0001\|ENOENT\|lockfile' $W/fz-$1.log | cut -c1-240
   for f2 in $(find node_modules -path "*node_modules/*/index.js" 2>/dev/null | xargs grep -l 'socket-patched' 2>/dev/null | head -8); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); }
start() { rm -rf $W/p; cp -r $NEWER $W/p; cd $W/p; }
for bin in $BINS; do
  echo "== $label, $bin: remove the dependent alone, a frozen install, vendor --check; then the dependency; then the rest"; start
  run $bin rmd1-$bin remove $PARENT --yes; frozen parent-$bin; run $bin rmd1c-$bin vendor --check
  run $bin rmd2-$bin remove $DEP --yes; frozen dep-$bin; run $bin rmd3-$bin vendor --revert --yes; frozen end-$bin
  echo "== $label, $bin: the dependency first, a frozen install; then the dependent; then the rest"; start
  run $bin rm1-$bin remove $DEP --yes; frozen dep1-$bin; run $bin rm1c-$bin vendor --check
  run $bin rm2-$bin remove $PARENT --yes; frozen parent1-$bin; run $bin rm3-$bin vendor --revert --yes; frozen end1-$bin
done
kill $HPID 2>/dev/null
