#!/bin/bash
# rows.sh <work-dir> <cli> <npm|pnpm> <vendored|hosted>: an Nx workspace (nx and @nx/js from the
# registry, NXV, default 24.2.1) whose app `api` depends on PKG, locked and installed by the real
# tool; the control (`nx run api:prune-lockfile`, Nx's Docker step: a package.json and a pruned
# lock in the app's output directory, then the frozen install over that directory alone on a cache
# of its own); the scan in <mode> against ../hapi.py and a reinstall; then the same step again:
# the pruned lock's entry for PKG, the frozen install, which copy the output installs, and the
# same with .socket/vendor copied beside the output (REMEDY=1), and a regular install of the
# output with no CI in the environment (PLAIN=1), which is what Nx's fallback message asks for.
# USEROVERRIDE=1 (pnpm): no scan; the project's own pnpm-workspace.yaml override of PKG to a tarball
# it holds under vendor/, to see what Nx makes of an override that is not socket-patch's.
# PKG (default left-pad@1.3.0) is the patched release; TOP=<name@version> is the one dependency
# the app declares (default: PKG), for a patched release that is transitive (PKG=is-number@6.0.0
# TOP=is-odd@3.0.1). HUMAN=1 prints the scan's own lines instead of its envelope. PORT (default 8781). Refuses a work directory that exists; stops
# its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PM=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8781}; HAPI=${HAPI:-$HERE/../hapi.py}; NXV=${NXV:-24.2.1}; PKG=${PKG:-left-pad@1.3.0}; PN=${PKG%@*}; PV=${PKG##*@}; TOP=${TOP:-$PKG}; TN=${TOP%@*}; TV=${TOP##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1 NX_DAEMON=false NX_NO_CLOUD=true NX_SKIP_NX_CACHE=true NX_TUI=false
cd "$W"; python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
sp() { local d=$1; shift; env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$d" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $* (in ${d#$W/})   exit $c"; python3 - $W/o.txt <<'PY'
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
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:300]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -${ELINES:-6} | cut -c1-700 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
mark() { [ -e "$1" ] && (grep -q 'socket-patched' "$1" && echo PATCHED || echo upstream) || echo "not installed"; }
held() { local n=0 p=0 f; for f in $(find "$1/node_modules" -path "*/node_modules/$PN/index.js" 2>/dev/null); do n=$((n+1)); grep -q socket-patched "$f" && p=$((p+1)); done; if [ $n = 0 ]; then echo "not installed"; elif [ $p = $n ]; then echo PATCHED; elif [ $p = 0 ]; then echo upstream; else echo "$p of $n copies patched"; fi; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
case $PM in
  npm)  LOCK=package-lock.json; INST="npm install --no-audit --no-fund"; FROZEN="npm ci --no-audit --no-fund"; WS='"workspaces":["apps/*"],';;
  pnpm) LOCK=pnpm-lock.yaml;    INST="pnpm install"; FROZEN="pnpm install --frozen-lockfile"; WS='';;
  *) echo "unknown tool $PM"; exit 2;;
esac
mkdir -p proj/apps/api && cd proj && git init -q .
printf '{"name":"mono","version":"1.0.0","private":true,%s"devDependencies":{"nx":"%s","@nx/js":"%s"}}\n' "$WS" $NXV $NXV > package.json
[ $PM = pnpm ] && printf 'packages:\n  - "apps/*"\n' > pnpm-workspace.yaml
# pnpm 11 and later fail an install over an unapproved build script (nx has one): decline it
[ $PM = pnpm ] && [ "$(pnpm --version | cut -d. -f1)" -ge 11 ] && printf 'allowBuilds:\n  nx: false\n' >> pnpm-workspace.yaml
# USEROVERRIDE=1: no socket-patch at all; the user's own override of PKG to a tarball of their own
if [ "${USEROVERRIDE:-0}" = 1 ]; then mkdir -p vendor && (cd vendor && npm pack $PKG --silent > /dev/null 2>&1) && printf 'overrides:\n  %s: file:vendor/%s-%s.tgz\n' "$PKG" $PN $PV >> pnpm-workspace.yaml; fi
echo '{}' > nx.json
cat > apps/api/package.json <<J
{"name":"api","version":"1.0.0","private":true,"dependencies":{"$TN":"$TV"},
 "nx":{"targets":{
  "build":{"executor":"nx:run-commands","options":{"command":"mkdir -p dist/apps/api && cp apps/api/index.js dist/apps/api/"},"outputs":["{workspaceRoot}/dist/apps/api"]},
  "prune-lockfile":{"executor":"@nx/js:prune-lockfile","options":{"buildTarget":"build"},"dependsOn":["build"]}}}}
J
echo "require('$TN')" > apps/api/index.js; printf 'node_modules/\ndist/\n.nx/\n' > .gitignore
$INST > "$W/inst.log" 2>&1; RC=$?; echo "== $PM $($PM --version), nx $NXV, $PKG, $MODE; install exit $RC"
G add -A >/dev/null 2>&1; G commit -qm init
layer() { # <label>
  rm -rf dist; npx nx run api:prune-lockfile --output-style=static > "$W/nx-$1.log" 2>&1; echo "  $1: nx run api:prune-lockfile exit $?"; sed 's/\x1b\[[0-9;]*m//g' "$W/nx-$1.log" | grep -i 'Original error\|falls back\|frozen-lockfile\|regular install\|warn' | head -6 | cut -c1-500 | sed "s|$W|<W>|g; s/^/    nx: /"
  echo "    the output's lock: $(wc -l < dist/apps/api/$LOCK) lines (the root lock: $(wc -l < $LOCK))"
  echo "    the output: $(cd dist/apps/api 2>/dev/null && find . -type f | sort | tr '\n' ' ' | cut -c1-400)"
  echo "    its package.json dependencies: $(node -e 'const p=require(process.argv[1]);console.log(JSON.stringify({dependencies:p.dependencies,overrides:p.overrides,pnpm:p.pnpm}))' "$W/proj/dist/apps/api/package.json" 2>&1 | cut -c1-400)"
  echo "    its lock's $PN: $(grep -n -A5 "$PN" dist/apps/api/$LOCK 2>/dev/null | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version\|integrity' | head -6 | tr -s ' ' | tr '\n' '|' | cut -c1-600)"
  rm -rf $W/img-$1; mkdir -p $W/img-$1 && cp -a dist/apps/api/. $W/img-$1/
  (cd $W/img-$1 && env npm_config_cache=$W/cache-$1/npm npm_config_store_dir=$W/cache-$1/pnpm XDG_CACHE_HOME=$W/cache-$1/xdg $FROZEN > "$W/img-$1.log" 2>&1; echo "    the image (the output alone, a cold cache), $FROZEN: exit $?"; grep -i 'err\|enoent\|not found\|no such' "$W/img-$1.log" | head -4 | cut -c1-500 | sed "s|$W|<W>|g; s/^/      /")
  echo "    the $PN the image holds: $(held $W/img-$1)"
  if [ "${PLAIN:-0}" = 1 ] && [ $1 != control ]; then  # what Nx's fallback message asks for: a regular install, as a Dockerfile RUN without CI
    rm -rf $W/img-$1-p; mkdir -p $W/img-$1-p && cp -a dist/apps/api/. $W/img-$1-p/; [ -d .socket/vendor ] && mkdir -p $W/img-$1-p/.socket && cp -a .socket/vendor $W/img-$1-p/.socket/vendor
    (cd $W/img-$1-p && env -u CI npm_config_cache=$W/cache-$1-p/npm npm_config_store_dir=$W/cache-$1-p/pnpm XDG_CACHE_HOME=$W/cache-$1-p/xdg $INST > "$W/img-$1-p.log" 2>&1; RC=$?; echo "    a regular install of the output (no CI$([ -d .socket/vendor ] && echo ', .socket/vendor beside it')), $INST: exit $RC"; grep -i 'err\|enoent\|not found\|no such\|overrid' "$W/img-$1-p.log" | head -4 | cut -c1-500 | sed "s|$W|<W>|g; s/^/      /")
    echo "    the $PN that image holds: $(held $W/img-$1-p)"
  fi
  if [ "${REMEDY:-0}" = 1 ] && [ -d .socket/vendor ] && [ $1 != control ]; then
    (cd $W/img-$1 && rm -rf node_modules && mkdir -p .socket && cp -a $W/proj/.socket/vendor .socket/vendor && env npm_config_cache=$W/cache-$1/npm npm_config_store_dir=$W/cache-$1/pnpm XDG_CACHE_HOME=$W/cache-$1/xdg $FROZEN > "$W/img-$1-r.log" 2>&1; echo "    with .socket/vendor copied beside the output, $FROZEN: exit $?"; grep -i 'err\|enoent\|not found\|no such' "$W/img-$1-r.log" | head -4 | cut -c1-500 | sed "s|$W|<W>|g; s/^/      /")
    echo "    the $PN the image holds: $(held $W/img-$1)"
  fi
}
layer control
if [ "${USEROVERRIDE:-0}" = 1 ]; then echo "    (the control above is the user's own override; no scan was run)"; exit 0; fi
if [ "${HUMAN:-0}" = 1 ]; then ELINES=30 sp $W/proj scan --mode $MODE --yes; else sp $W/proj scan --mode $MODE --yes --json; fi
$INST > "$W/inst2.log" 2>&1; RC=$?; echo "  $INST after the scan: exit $RC; the installed $PN: $(held $W/proj)"
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
echo "  the lock's $PN: $(grep -n -A5 "$PN" $LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1' | head -5 | tr -s ' ' | tr '\n' '|' | cut -c1-600)"
sp $W/proj vex --product pkg:npm/mono@1.0.0 -O -
layer after
sp $W/img-after vex --product pkg:npm/api@1.0.0 -O -
