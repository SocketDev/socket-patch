#!/bin/bash
# rows.sh <new-work-dir> <cli> <rows-dir> <npm|pnpm> <vendored|hosted> <range|exact|force>:
# the tool's own audit fix over a pin of a release with a live advisory.
#
# One project on minimist 1.2.5 (GHSA-xvch-5gv4-984h), locked and installed by the real tool.
#   range: the manifest says ^1.2.5 (the lock holds 1.2.5), so the fix is in range;
#   exact: the manifest says 1.2.5, so no fix is in range;
#   force: exact, and the fix is run with --force (npm only).
# PN, PV and DEPS (the manifest's dependencies object) name another patched release, such as a
# transitive one: PN=minimist PV=0.0.8 DEPS='{"mkdirp":"0.5.1"}' with the shape `exact`.
# NPM=<command> runs another npm (a wrapper script around a release installed from the registry).
# The scan in <mode> against ../hapi.py, a reinstall, then `npm audit fix` (pnpm: `pnpm audit
# --fix`, then `pnpm install --no-frozen-lockfile`, as pnpm says to). After it: the lock entry,
# the manifest's override table, a frozen install of a fresh checkout from a cold cache, what
# `require` loads, the audit again, and what socket-patch says of the tree (a dry scan,
# `vendor --check` in vendored mode, `vex`). The control row is the same fix with no scan.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; PM=$4; MODE=$5; SHAPE=$6
PORT=${PORT:-8761}; PN=${PN:-minimist}; PV=${PV:-1.2.5}; NPM=${NPM:-npm}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 DO_NOT_TRACK=1 CI=1
export npm_config_cache=$W/cache/npm npm_config_store_dir=$W/cache/pnpm XDG_CACHE_HOME=$W/cache/xdg
cd "$W"
case $PM in
  npm)  PMF="npm@$($NPM --version)";   INST="$NPM install --no-audit --no-fund"; AUDIT="$NPM audit"; FROZEN="$NPM ci --no-audit --no-fund"; LOCK=package-lock.json
        FIX="$NPM audit fix"; [ $SHAPE = force ] && FIX="$NPM audit fix --force";;
  pnpm) PMF="pnpm@$(pnpm --version)"; INST="pnpm install"; AUDIT="pnpm audit"; FROZEN="pnpm install --frozen-lockfile"; LOCK=pnpm-lock.yaml
        FIX="pnpm audit --fix";;
  *) echo "unknown tool $PM"; exit 2;;
esac
python3 "$ROWS/hapi.py" $PORT "$W/api.log" $PN@$PV > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
sp() { env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-700:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification'), [p.get('@id') for p in s.get('products',[])][:2], [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])][:3]) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:260]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:330]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -5 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
audit() { local out rc; out=$(cd "$W/proj" && $AUDIT 2>&1); rc=$?
  local names=no; printf '%s' "$out" | grep -q -i "$PN" && names=yes
  echo "  [$1] \$ $AUDIT   exit $rc; names $PN: $names; $(printf '%s' "$out" | grep -i -E 'vulnerabilit|No known|found 0|fix available' | head -2 | tr -s ' ' | tr '\n' '|' | cut -c1-200)"; }
mark() { local d=${1:-$W/proj} f v; f=$(cd "$d" && node -e 'try{console.log(require.resolve(process.argv[1]+"/package.json"))}catch(e){console.log("")}' $PN 2>/dev/null)
  [ -z "$f" ] && { echo absent; return; }; v=$(node -p "require('$f').version"); f=${f%/package.json}/index.js
  grep -q 'socket-patched' "$f" && echo "$v PATCHED" || echo "$v upstream"; }
state() { # the lock entry and the manifest
  echo "    lock: $(grep -n -B1 -A6 "$PN" $W/proj/$LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version\|minimist@' | head -6 | tr -s ' ' | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g; s|sha512-[A-Za-z0-9+/=]*|sha512-<…>|g' | cut -c1-420)"
  echo "    package.json: $(node -e 'const p=require(process.argv[1]); console.log(JSON.stringify({dependencies:p.dependencies, overrides:p.overrides, pnpm:p.pnpm, resolutions:p.resolutions}))' $W/proj/package.json | cut -c1-360)"
  [ -e $W/proj/pnpm-workspace.yaml ] && echo "    pnpm-workspace.yaml: $(tr '\n' '|' < $W/proj/pnpm-workspace.yaml | cut -c1-300)"; }
fresh() { rm -rf "$W/fresh" "$W/cache"; mkdir -p "$W/fresh"; (cd "$W/proj" && git ls-files -co --exclude-standard | tar cf - -T - 2>/dev/null) | (cd "$W/fresh" && tar xf -)
  (cd "$W/fresh" && $FROZEN > "$W/frozen.log" 2>&1); echo "  fresh checkout, cold cache \$ $FROZEN: exit $?; loads: $(mark "$W/fresh")$(grep -i -E 'ERR|error' "$W/frozen.log" | head -2 | cut -c1-200 | sed 's/^/ | /' | tr '\n' ' ')"; }
mkdir -p proj && cd proj && git init -q .
DEPS=${DEPS:-"{\"$PN\":\"$PV\"}"}
printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"%s","dependencies":%s}\n' "$PMF" "$DEPS" > package.json
printf 'node_modules/\n' > .gitignore
$INST > "$W/inst.log" 2>&1; rc=$?
if [ $SHAPE = range ]; then sed -i "s/\"$PN\":\"$PV\"/\"$PN\":\"^$PV\"/" package.json; $INST >> "$W/inst.log" 2>&1; fi
echo "== $PMF, $PN@$PV, $MODE, $SHAPE; install exit $rc; loads: $(mark)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
audit before
if [ $MODE != control ]; then
  sp scan --mode $MODE --yes --json
  $INST > "$W/inst2.log" 2>&1; echo "  \$ $INST after the scan: exit $?; loads: $(mark)"
  state
  git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm pinned
fi
out=$($FIX 2>&1); rc=$?; printf '%s\n' "$out" > "$W/fix.log"
echo "  \$ $FIX: exit $rc; $(printf '%s' "$out" | grep -i -E 'changed|added|removed|vulnerabilit|fix available|overrides|No fixes|were added|ERR' | head -4 | tr -s ' ' | tr '\n' '|' | cut -c1-330)"
if [ $PM = pnpm ]; then out=$(pnpm install --no-frozen-lockfile 2>&1); echo "  \$ pnpm install --no-frozen-lockfile: exit $?; $(printf '%s' "$out" | grep -i -E 'ERR|WARN' | head -2 | tr '\n' '|' | cut -c1-240)"; fi
echo "  loads after the fix: $(mark); git status: $(git status --short | tr '\n' ' ' | cut -c1-200)"
state
fresh
audit after-fix
if [ $MODE != control ]; then
  sp scan --mode $MODE --dry-run --json
  [ $MODE = vendored ] && sp vendor --check --json
  sp vex --product pkg:npm/app@1.0.0 -O -
fi
