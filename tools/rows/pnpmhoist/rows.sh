#!/bin/bash
# rows.sh <work-dir> <cli>: agent mode over a real pnpm install laid out under a setting. Two projects
# A and B on one store of their own (is-odd@3.0.1, which brings is-number@6.0.0, and left-pad@1.3.0),
# installed by the pnpm on PATH under PNPMWS (appended to pnpm-workspace.yaml) or NPMRC. An agent
# record for is-number (transitive) and left-pad (direct) staged by ../stage.py in A, then
# `apply --offline`, where each copy A and B can load stands, the store's files, `apply --check`,
# `vex`, `rollback --offline`, the same reads, and what A's files differ by from before the apply.
# No patch service. The script refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1
mk() { mkdir -p $W/$1 && cd $W/$1 && printf '{"name":"%s","version":"1.0.0","private":true,"dependencies":{"is-odd":"3.0.1","left-pad":"1.3.0"}}\n' $1 > package.json
  printf 'storeDir: %s/store\n' "$W" > pnpm-workspace.yaml
  [ -n "${PNPMWS:-}" ] && printf '%b' "$PNPMWS" >> pnpm-workspace.yaml
  [ -n "${NPMRC:-}" ] && printf 'store-dir=%s/store\n%b' "$W" "$NPMRC" > .npmrc
  pnpm install --silent > $W/inst-$1.log 2>&1; echo "  $1: pnpm install exit $?"; }
copies() { find $W/$1/node_modules \( -path "*/node_modules/$2/index.js" \) 2>/dev/null | sort; }
state() { local p; for p in is-number left-pad; do local n=0 pt=0 real=0 f
  for f in $(copies $1 $p); do n=$((n+1)); grep -q SOCKET_PATCHED "$f" && pt=$((pt+1)); done
  real=$(for f in $(copies $1 $p); do readlink -f "$f"; done | sort -u | wc -l)
  printf '    %-22s %-10s %s path(s), %s file(s), %s patched; node loads: %s\n' "$1 $2" $p $n $real $pt "$(cd $W/$1 && node -e "
const fs=require('fs');const r=(p)=>{try{const f=require.resolve(p);return (fs.readFileSync(f,'utf8').includes('SOCKET_PATCHED')?'PATCHED':'upstream')+' nlink='+fs.statSync(f).nlink}catch(e){return 'unresolvable'}};
const viaOdd=()=>{try{const f=require.resolve('is-number',{paths:[require('path').dirname(require.resolve('is-odd'))]});return (fs.readFileSync(f,'utf8').includes('SOCKET_PATCHED')?'PATCHED':'upstream')+' nlink='+fs.statSync(f).nlink}catch(e){return 'unresolvable'}};
console.log('$p'==='is-number' ? 'root: '+r('is-number')+'; via is-odd: '+viaOdd() : r('left-pad'))" 2>&1 | tail -1)"; done; }
storecopies() { local n=0 p=0 f; for f in $(grep -rl 'isNumber\|leftPad' $W/store 2>/dev/null | grep -v '\.json$\|index/' ); do n=$((n+1)); grep -q SOCKET_PATCHED $f && p=$((p+1)); done; echo "    the store: $n content files of the two packages, $p hold the patch"; }
step() { echo "  \$ socket-patch $*"; (cd $W/A && "$BIN" "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"); python3 - $W/o.txt <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-500:].replace('\n','\n    ')); sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('products',[{}])[0].get('subcomponents',[{}])[0].get('@id'), s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]), [ (f.get('path'), f.get('verified')) for f in ev.get('files',[])][:4])
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
P
grep -v '^$' $W/e.txt | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
echo "== pnpm $(pnpm --version); PNPMWS=$(printf '%s' "${PNPMWS:-}" | tr '\n' ' ') NPMRC=$(printf '%s' "${NPMRC:-}" | tr '\n' ' ')"
mk A; mk B
echo "  A's install record: $(python3 - $W/A/node_modules/.modules.yaml <<'P'
import json,sys
t=open(sys.argv[1]).read()
try:
    d=json.loads(t); print({k:d.get(k) for k in ('nodeLinker','layoutVersion','hoistPattern','publicHoistPattern','shamefullyHoist','virtualStoreDir','storeDir') if k in d})
except Exception: print(' '.join(l.strip() for l in t.splitlines() if l.split(':')[0].strip() in ('nodeLinker','layoutVersion','hoistPattern','publicHoistPattern','shamefullyHoist','virtualStoreDir','storeDir') or l.startswith('  - ')) [:300])
P
)" | sed "s|$W|<W>|g"
echo "  A's node_modules top level: $(ls -A $W/A/node_modules | tr '\n' ' ')"
state A installed; state B installed; storecopies
cd $W/A && git init -q . && printf 'node_modules/\n' > .gitignore
(cd $W/A && find node_modules -type f -o -type l | sort | xargs -d '\n' ls -ld --time-style=+ 2>/dev/null | awk '{print $1, $2, $5, $6, $7, $8}' > $W/before.txt; find -L node_modules -name index.js -path '*node_modules/is-number/*' -o -name index.js -path '*node_modules/left-pad/*' 2>/dev/null | sort | xargs sha256sum > $W/before.sum 2>/dev/null)
N=$(readlink -f $(copies A is-number | head -1)); L=$(readlink -f $(copies A left-pad | head -1))
python3 $STAGE $W/A "eeeeeeee-0000-4000-8000-0000000000d1=pkg:npm/is-number@6.0.0=package/index.js=$N=\n// SOCKET_PATCHED\n" "eeeeeeee-0000-4000-8000-0000000000d2=pkg:npm/left-pad@1.3.0=package/index.js=$L=\n// SOCKET_PATCHED\n" | sed 's/^/  staged: /'
step apply --offline --json; state A "after apply"; state B "after A's apply"; storecopies
step apply --check --json
step vex --product pkg:generic/app@1 -O -
step list --json
rm -rf $W/B/node_modules; (cd $W/B && pnpm install --silent --offline > $W/inst-B2.log 2>&1; echo "  B: a new install from the store: exit $?"); state B "new install"
step rollback --offline --yes --json; state A "after rollback"; storecopies
(cd $W/A && find node_modules -type f -o -type l | sort | xargs -d '\n' ls -ld --time-style=+ 2>/dev/null | awk '{print $1, $2, $5, $6, $7, $8}' > $W/after.txt; find -L node_modules -name index.js -path '*node_modules/is-number/*' -o -name index.js -path '*node_modules/left-pad/*' 2>/dev/null | sort | xargs sha256sum > $W/after.sum 2>/dev/null)
echo "  A's tree after the undo against before the apply: $(diff $W/before.txt $W/after.txt | grep -c '^[<>]') listing lines differ, $(diff $W/before.sum $W/after.sum | grep -c '^[<>]') content sums differ"
diff $W/before.txt $W/after.txt | head -6 | cut -c1-200 | sed 's/^/    /'
