#!/bin/bash
# usage: flows.sh <cli> <work dir> <pnpm> <label>     env: PORT (hapi.py's), TOOLS (<tools/rows>), ONLY (ABCD)
# Start `hapi.py $PORT <log> left-pad@1.3.0 left-pad@1.1.3`. Hosted mode over a pnpm lock with an env document (#2592).
#   A  project left-pad@1.3.0, config left-pad@1.1.3
#   B  the same release (1.1.3) in both documents
#   C  config left-pad@1.1.3 alone, nothing in the project
#   D  A's lock with the env entry pinned by hand as a release before #2592 wrote it; then the printed remedy
# After each scan or undo: a frozen install of the files in a fresh copy with an empty store.
BIN=$1; W=$2; PN=$3; LABEL=$4; TOOLS=${TOOLS:?}; export BIN PORT ROW_HOME=$W/home CI=1; mkdir -p $ROW_HOME
sp() { "$TOOLS/migrate/sp.sh" "$@"; }
mk() { # dir projectdep configdep
  rm -rf $1 $1-store; mkdir -p $1
  printf '{"name":"app","version":"1.0.0","private":true,"scripts":{"hello":"echo hi"}}\n' > $1/package.json
  ( cd $1; [ -n "$2" ] && $PN add left-pad@$2 --store-dir $1-store > $1.add.log 2>&1
    $PN add --config left-pad@$3 --store-dir $1-store > $1.addc.log 2>&1 )
  cp $1/pnpm-lock.yaml $1.lock.orig
}
env_doc() { sed -n '1,/^---$/p' $1; }
state() { # dir
  local d=$1 f=$1-fresh
  rm -rf $f $f-store; mkdir -p $f; (cd $d && tar cf - --exclude=node_modules --exclude=.git .) | (cd $f && tar xf -)
  ( cd $f; $PN install --frozen-lockfile --store-dir $f-store > $d.frozen.log 2>&1; echo $? > $d.frozen.exit )
  local proj=$(cd $f && node -e 'try{console.log(require("fs").realpathSync(require.resolve("left-pad")))}catch(e){}' 2>/dev/null)
  local cfg=$(ls $f/node_modules/.pnpm-config/left-pad/index.js 2>/dev/null | head -1)
  echo "    lock: env doc $(env_doc $d/pnpm-lock.yaml | cmp -s - <(env_doc $d.lock.orig) && echo 'as pnpm wrote it' || echo CHANGED), $(grep -c "127.0.0.1:$PORT" $d/pnpm-lock.yaml) line(s) name the patch server ($(env_doc $d/pnpm-lock.yaml | grep -c "127.0.0.1:$PORT") in the env doc); whole lock $(cmp -s $d/pnpm-lock.yaml $d.lock.orig && echo 'equal to the original' || echo 'differs from the original')"
  echo "    pnpm-workspace.yaml keys: $(grep -o '^[A-Za-z]*' $d/pnpm-workspace.yaml 2>/dev/null | tr '\n' ' '); .npmrc: $([ -f $d/.npmrc ] && wc -l < $d/.npmrc || echo none)"
  echo "    frozen install, fresh copy, empty store: exit $(cat $d.frozen.exit) [$(grep -o 'ERR_PNPM_[A-Z_]*' $d.frozen.log | sort -u | tr '\n' ' ')]; project copy: $([ -n "$proj" ] && (head -c 20 $proj | grep -q socket-patched && echo patched || echo unpatched) || echo none); config copy: $([ -n "$cfg" ] && (head -c 20 $cfg | grep -q socket-patched && echo patched || echo unpatched) || echo none)"
}
scan() { N=$((${N:-0}+1)); echo "  -- scan --mode hosted --yes --json   ($(basename $1).scan$N.json)"; sp $1 scan --mode hosted --yes --json > $1.scan$N.json 2>&1
  python3 - $1.scan$N.json <<'PY'
import json,sys,re
t=open(sys.argv[1]).read(); ex=re.findall(r'exit=(\d+)',t)[-1]; j=t[:t.rfind('exit=')]
try: d=json.loads(j)
except Exception as e: print('    not JSON:',j[:300]); sys.exit()
def walk(o,k,out):
    if isinstance(o,dict):
        for a,b in o.items():
            if a==k: out.append(b)
            walk(b,k,out)
    elif isinstance(o,list):
        for b in o: walk(b,k,out)
w=[]; walk(d,'warnings',w); codes=[x.get('code') for l in w if isinstance(l,list) for x in l if isinstance(x,dict)]
ev=[]; walk(d,'events',ev); acts=[(x.get('action'),x.get('purl'),x.get('errorCode') or x.get('code')) for l in ev if isinstance(l,list) for x in l if isinstance(x,dict)]
print('    exit',ex,'| status',d.get('status'),'| warnings',sorted(set(codes)),'| events',acts[:6])
for l in w:
    if isinstance(l,list):
        for x in l:
            if isinstance(x,dict) and 'config_dependency' in (x.get('code') or ''): print('    ',x.get('code'),':',(x.get('detail') or x.get('message') or '')[:520])
PY
}
flow() { # name projectdep configdep
  local d=$W/$LABEL-$1; N=0; echo "== $LABEL flow $1 (project: ${2:-none}, config: $3)"; mk $d "$2" $3; scan $d; state $d
  echo "  -- scan again"; scan $d
  echo "  -- vex"; sp $d vex -O $d.vex.json | cut -c1-260 | tail -3; python3 -c "import json;d=json.load(open('$d.vex.json'));print('    statements:',[(s.get('status'),[p.get('@id') for p in s.get('products',[])]) for s in d.get('statements',[])])" 2>/dev/null
  echo "  -- rollback --yes"; sp $d rollback --yes | cut -c1-300 | tail -3; state $d
}
for f in $(echo ${ONLY:-ABCD} | grep -o .); do case $f in
  A) flow A 1.3.0 1.1.3;;
  B) flow B 1.1.3 1.1.3;;
  C) flow C "" 1.1.3;;
  D) d=$W/$LABEL-D; N=0; echo "== $LABEL flow D (A's lock, the env entry pinned as before #2592)"; mk $d 1.3.0 1.1.3
     sp $d scan --mode hosted --yes > $d.scan0.log 2>&1; echo "  (after the first scan)"; state $d
     python3 - $d/pnpm-lock.yaml $PORT <<'PY'
import sys,re,json,urllib.request
p,port=sys.argv[1:]; t=open(p).read()
head,sep,rest=t.partition('\n---\n')
doc=None
import subprocess
# the patch's own registry document for 1.1.3
log=open(p).read()
m=re.search(r'(http://127\.0\.0\.1:%s/patch/npm/left-pad/)1\.3\.0/([0-9a-f-]+)/([0-9a-f-]+)/' % port, rest)
assert m, 'no project pin to copy the URL shape from'
tok=m.group(2)
# ask the batch API for the 1.1.3 uuid through its registry document: uuids are a0000000 + index
for i in range(4):
    u="%08x-1111-4111-8111-%012x" % (0xa0000000+i, i)
    try:
        d=json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/patch/npm/left-pad/1.1.3/{tok}/{u}/left-pad"))
        dist=d['versions']['1.1.3']['dist']; break
    except Exception: dist=None
assert dist, 'no registry document for 1.1.3'
n=re.subn(r'(left-pad@1\.1\.3:\n\s+resolution: )\{integrity: [^}]+\}', r'\1{integrity: %s, tarball: %s}' % (dist['integrity'], dist['tarball']), head)
assert n[1]==1
open(p,'w').write(n[0]+sep+rest)
PY
     echo "  (the env entry now names the patch's tarball)"; state $d; scan $d; state $d
     echo "  -- the printed remedy: rollback pkg:npm/left-pad@1.1.3 --yes"; sp $d rollback pkg:npm/left-pad@1.1.3 --yes | cut -c1-300 | tail -3; state $d
     echo "  -- then the scan"; scan $d; state $d;;
esac; done
