#!/bin/bash
# rows.sh <work-dir> <cli>: agent mode over a Yarn berry node-modules install whose layout a setting
# changes. A workspace root and two members a and b, each on left-pad@1.3.0 and is-odd@3.0.1 (which
# brings is-number@6.0.0), installed by the berry release YBJS names under RC (lines appended to
# .yarnrc.yml: nmHoistingLimits, nmMode). Agent records for left-pad and is-number staged by
# ../stage.py at the root, `apply --offline` from the root, which copies each member loads, the
# global store when nmMode links into one, `apply --check`, `vex`, an install again (does Yarn put
# the upstream bytes back?), `rollback --offline`, the same reads.
# No patch service. The script refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
YB="node ${YBJS:?yarn.js of a berry release}"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1 YARN_ENABLE_TELEMETRY=0 YARN_ENABLE_IMMUTABLE_INSTALLS=false
export HOME=$W/home; mkdir -p $HOME
P=$W/proj; mkdir -p $P/packages/a $P/packages/b; cd $P
printf '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"]}\n' > package.json
for m in a b; do printf '{"name":"%s","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1","left-pad":"1.3.0"}}\n' $m > packages/$m/package.json; done
printf 'nodeLinker: node-modules\nenableGlobalCache: false\n%b' "${RC:-}" > .yarnrc.yml
touch yarn.lock; $YB install > $W/inst.log 2>&1; echo "== yarn $($YB --version); RC=$(printf '%s' "${RC:-}" | tr '\n' ' '); install exit $?"
copies() { find $P -path "*/node_modules/$1/index.js" -not -path '*/.yarn/*' 2>/dev/null | sort; }
state() { local p; for p in is-number left-pad; do local n=0 pt=0 f
  for f in $(copies $p); do n=$((n+1)); grep -q SOCKET_PATCHED "$f" && pt=$((pt+1)); done
  printf '    %-16s %-10s %s copies (%s), %s patched; loads: a %s, b %s\n' "$1" $p $n "$(for f in $(copies $p); do printf '%s:nlink=%s ' "$(dirname ${f#$P/})" "$(stat -c %h $f)"; done)" $pt \
   "$(cd $P/packages/a && node -e "const fs=require('fs'),path=require('path');const base='$p'==='is-number'?path.dirname(require.resolve('is-odd')):process.cwd();const f=require.resolve('$p',{paths:[base]});console.log(fs.readFileSync(f,'utf8').includes('SOCKET_PATCHED')?'PATCHED':'upstream')" 2>&1 | tail -1)" \
   "$(cd $P/packages/b && node -e "const fs=require('fs'),path=require('path');const base='$p'==='is-number'?path.dirname(require.resolve('is-odd')):process.cwd();const f=require.resolve('$p',{paths:[base]});console.log(fs.readFileSync(f,'utf8').includes('SOCKET_PATCHED')?'PATCHED':'upstream')" 2>&1 | tail -1)"; done; }
index() { local d=$HOME/.yarn/berry/store; [ -d $d ] && echo "    the global store (\$HOME/.yarn/berry/store): $(find $d -type f | wc -l) files, $(grep -rl SOCKET_PATCHED $d 2>/dev/null | wc -l) hold the patch, $(find $d -type f -links +1 | wc -l) linked from elsewhere" || echo "    no global store"; }
step() { echo "  \$ socket-patch $*"; (cd $P && "$BIN" "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"); python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-500:].replace('\n','\n    ')); sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification'), tuple(sorted(sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])))) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
PY
grep -v '^$' $W/e.txt | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
state installed; index
git init -q . && printf 'node_modules/\n.yarn/\n' > .gitignore
N=$(copies is-number | head -1); L=$(copies left-pad | head -1)
python3 $STAGE $P "eeeeeeee-0000-4000-8000-0000000000e1=pkg:npm/is-number@6.0.0=package/index.js=$N=\n// SOCKET_PATCHED\n" "eeeeeeee-0000-4000-8000-0000000000e2=pkg:npm/left-pad@1.3.0=package/index.js=$L=\n// SOCKET_PATCHED\n" > /dev/null
step apply --offline --json; state "after apply"; index
step apply --check --json
step vex --product pkg:generic/app@1 -O -
$YB install > $W/inst2.log 2>&1; echo "  yarn install again: exit $?"; state "after install"
step apply --check --json
step rollback --offline --yes --json; state "after rollback"; index
