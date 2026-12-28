#!/bin/bash
# rows.sh <work-dir> <cli> <npm|pnpm|yarn1|bun> <vendored|hosted|agent>: a Turborepo workspace (apps/web
# on PKG and on the member packages/ui; apps/api on ms) locked and installed by the real tool, the
# scan in <mode> against ../hapi.py, a reinstall, `vex`, then what Turborepo's Docker recipe does:
# `turbo prune web --docker`, the frozen install over out/json alone (the dependency layer), then
# out/full copied over it and `vex`, `apply --check` and `vendor --check` there. It prints which
# files of .socket/ reach out/, the pruned lock's entry for PKG, and whether the copy the image
# installs holds the patch. The image's installs run on caches of their own (a warm npm cache
# serves a `file:` tarball that is not there, by its integrity). PLAIN=1 adds the plain install,
# PRE=1 the control (the prune and the frozen install before the scan),
# REMEDY=1 the frozen install again with .socket/vendor copied beside out/json. HUMAN=1 prints the
# scan's own lines instead of its envelope.
# TURBO=<path to the turbo binary> (npm i turbo); PKG (default left-pad@1.3.0); PORT (default 8741).
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PM=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8741}; HAPI=${HAPI:-$HERE/../hapi.py}; TURBO=${TURBO:-turbo}
PKG=${PKG:-left-pad@1.3.0}; PN=${PKG%@*}; PV=${PKG##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 TURBO_TELEMETRY_DISABLED=1 DO_NOT_TRACK=1 CI=1
cd "$W"; PIDS=
if [ "$MODE" != agent ]; then python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4; fi
sp() { local d=$1; shift; env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$d" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $* (in ${d#$W/})   exit $c" | sed "s|$W|<W>|g"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-1200:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:500]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:600]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -${ELINES:-10} | cut -c1-900 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
mark() { [ -e "$1" ] && (grep -q 'socket-patched\|SOCKET_PATCHED' "$1" && echo PATCHED || echo upstream) || echo absent; }
copy() { local f; f=$(cd "$1" 2>/dev/null && node -e 'try{console.log(require.resolve(process.argv[1]+"/index.js",{paths:[process.argv[2]]}))}catch(e){console.log("")}' $PN "$1/apps/web" 2>/dev/null); echo "    the $PN that apps/web loads in ${1#$W/}: $([ -n "$f" ] && mark "$f" || echo "not installed")"; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
case $PM in
  npm)   PMV=$(npm --version);  PMF="npm@$PMV";  LOCK=package-lock.json; INST="npm install --no-audit --no-fund"; FROZEN="npm ci --no-audit --no-fund"; WS='"workspaces":["apps/*","packages/*"],'; UIDEP='"*"';;
  pnpm)  PMV=$(pnpm --version); PMF="pnpm@$PMV"; LOCK=pnpm-lock.yaml;    INST="pnpm install";  FROZEN="pnpm install --frozen-lockfile"; WS=''; UIDEP='"workspace:*"';;
  yarn1) PMV=$(yarn --version); PMF="yarn@$PMV"; LOCK=yarn.lock;         INST="yarn install";  FROZEN="yarn install --frozen-lockfile"; WS='"workspaces":["apps/*","packages/*"],'; UIDEP='"*"';;
  bun)   PMV=$(bun --version);  PMF="bun@$PMV";  LOCK=bun.lock;          INST="bun install";   FROZEN="bun install --frozen-lockfile"; WS='"workspaces":["apps/*","packages/*"],'; UIDEP='"workspace:*"'; export BUN_INSTALL_CACHE_DIR=$W/buncache;;
  *) echo "unknown tool $PM"; exit 2;;
esac
mkdir -p proj/apps/web proj/apps/api proj/packages/ui && cd proj && git init -q .
printf '{"name":"mono","version":"1.0.0","private":true,%s"packageManager":"%s","devDependencies":{}}\n' "$WS" "$PMF" > package.json
[ $PM = pnpm ] && printf 'packages:\n  - "apps/*"\n  - "packages/*"\n' > pnpm-workspace.yaml
printf '{"$schema":"https://turborepo.com/schema.json","tasks":{"build":{"dependsOn":["^build"]}}}\n' > turbo.json
printf '{"name":"web","version":"1.0.0","private":true,"scripts":{"build":"node -e 1"},"dependencies":{"%s":"%s","@repo/ui":%s}}\n' $PN $PV "$UIDEP" > apps/web/package.json
printf '{"name":"api","version":"1.0.0","private":true,"scripts":{"build":"node -e 1"},"dependencies":{"ms":"2.1.3"}}\n' > apps/api/package.json
printf '{"name":"@repo/ui","version":"1.0.0","private":true,"main":"index.js","dependencies":{"is-number":"7.0.0"}}\n' > packages/ui/package.json
echo 'module.exports = 1' > packages/ui/index.js; echo 'require("left-pad")' > apps/web/index.js
printf 'node_modules/\nout/\n.turbo/\n' > .gitignore
$INST > "$W/inst.log" 2>&1; RC=$?; echo "== $PMF, turbo $($TURBO --version 2>/dev/null | tail -1), $PKG, $MODE; install exit $RC"; copy $W/proj
G add -A >/dev/null 2>&1; G commit -qm init
if [ "${PRE:-0}" = 1 ]; then  # the control: the same layer before the scan, on a cache of its own
  $TURBO prune web --docker > "$W/prune0.log" 2>&1; echo "  control, before the scan: turbo prune web --docker exit $?"; grep -i 'error\|warn\|x ' "$W/prune0.log" | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    /"
  mkdir -p $W/img0 && cp -a out/json/. $W/img0/ && (cd $W/img0 && env BUN_INSTALL_CACHE_DIR=$W/img0cache/bun npm_config_cache=$W/img0cache/npm YARN_CACHE_FOLDER=$W/img0cache/yarn npm_config_store_dir=$W/img0cache/pnpm XDG_CACHE_HOME=$W/img0cache/xdg $FROZEN > "$W/img0-frozen.log" 2>&1; echo "  control, COPY out/json + $FROZEN: exit $?"; grep -i 'err\|enoent' "$W/img0-frozen.log" | head -3 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    /"); copy $W/img0; rm -rf out
fi
if [ "$MODE" = agent ]; then
  f=$(node -e 'console.log(require.resolve(process.argv[1]+"/index.js",{paths:[process.argv[2]]}))' $PN "$W/proj/apps/web")
  python3 $HERE/../stage.py $W/proj "eeeeeeee-0000-4000-8000-0000000000d1=pkg:npm/$PKG=package/index.js=$f=\n// SOCKET_PATCHED\n" | sed 's/^/  staged: /'
  sp $W/proj apply --offline --json
else
  if [ "${HUMAN:-0}" = 1 ]; then ELINES=40 sp $W/proj scan --mode $MODE --yes; else sp $W/proj scan --mode $MODE --yes --json; fi
  $INST > "$W/inst2.log" 2>&1; echo "  $INST after the scan: exit $?"
fi
copy $W/proj
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
echo "  committed under .socket/: $(git ls-files .socket | sed 's|[0-9a-f]\{40,\}|<hash>|g' | tr '\n' ' ' | cut -c1-600)"
echo "  the lock's $PN: $(grep -n -A4 "$PN" $LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version' | head -6 | tr -s ' ' | tr '\n' '|' | cut -c1-600)"
sp $W/proj vex --product pkg:npm/mono@1.0.0 -O -
$TURBO prune web --docker > "$W/prune.log" 2>&1; echo "  \$ turbo prune web --docker   exit $?"; grep -v '^$' "$W/prune.log" | head -8 | sed "s|$W|<W>|g; s/^/    /"
echo "    out/json: $(cd out/json 2>/dev/null && find . -type f -not -path './node_modules/*' | sort | tr '\n' ' ' | cut -c1-700)"
echo "    out/full: $(cd out/full 2>/dev/null && find . -type f -not -path './node_modules/*' | sort | tr '\n' ' ' | cut -c1-700)"
echo "    .socket in out/: $(find out -path '*.socket*' -type f 2>/dev/null | sed 's|[0-9a-f]\{40,\}|<hash>|g' | tr '\n' ' ' | cut -c1-500)"
PL=$(ls out/json/$LOCK out/$LOCK 2>/dev/null | head -1)
echo "    the pruned lock ($PL): $(grep -n -A4 "$PN" "$PL" 2>/dev/null | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version' | head -6 | tr -s ' ' | tr '\n' '|' | cut -c1-600)"
# the image: the dependency layer is out/json alone, and an image build starts with no cache
mkdir -p $W/img && cp -a out/json/. $W/img/ && cd $W/img
export BUN_INSTALL_CACHE_DIR=$W/imgcache/bun npm_config_cache=$W/imgcache/npm YARN_CACHE_FOLDER=$W/imgcache/yarn npm_config_store_dir=$W/imgcache/pnpm XDG_CACHE_HOME=$W/imgcache/xdg
$FROZEN > "$W/img-frozen.log" 2>&1; echo "  image, COPY out/json + $FROZEN: exit $?"; grep -i 'err\|enoent\|not found\|no such\|warn' "$W/img-frozen.log" | head -5 | cut -c1-500 | sed "s|$W|<W>|g; s/^/    /"
copy $W/img
if [ "${PLAIN:-0}" = 1 ]; then rm -rf node_modules; $INST > "$W/img-plain.log" 2>&1; echo "  image, the same layer with $INST: exit $?"; grep -i 'err\|enoent\|not found\|no such' "$W/img-plain.log" | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    /"; copy $W/img; echo "    its lock's $PN now: $(grep -n -A4 "$PN" $LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1' | head -4 | tr -s ' ' | tr '\n' '|' | cut -c1-500)"; fi
if [ "${REMEDY:-0}" = 1 ] && [ -d $W/proj/.socket/vendor ]; then rm -rf node_modules; mkdir -p .socket && cp -a $W/proj/.socket/vendor .socket/vendor; $FROZEN > "$W/img-remedy.log" 2>&1; echo "  image, COPY out/json + COPY .socket/vendor + $FROZEN: exit $?"; grep -i 'err\|enoent\|not found\|no such' "$W/img-remedy.log" | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    /"; copy $W/img; fi
cp -a $W/proj/out/full/. $W/img/; echo "  image, COPY out/full: .socket there: $(cd $W/img && find . -path './.socket*' -type f | head -5 | sed 's|[0-9a-f]\{40,\}|<hash>|g' | tr '\n' ' ')"
sp $W/img vex --product pkg:npm/mono@1.0.0 -O -
sp $W/img apply --check --offline
[ "$MODE" = vendored ] && sp $W/img vendor --check
