#!/bin/bash
# js.sh <new-work-dir> <cli> <npm|pnpm|yarn1|bun|berry> <agent|vendored|hosted>: the documented
# `trivy fs --vex socket.vex.json --show-suppressed .` over an npm-family project. One project on
# PKG (default minimist@1.2.5), locked and installed by the real tool; Trivy before; the patch in
# <mode> against ../hapi.py, whose record claims the release's real advisory (HAPI_VULNS; default
# minimist's GHSA-xvch-5gv4-984h, CVE-2021-44906); a reinstall; Trivy again; `socket-patch vex
# --output socket.vex.json`; Trivy with the document. agent: a record staged by ../stage.py and
# `apply --offline` (the lock does not change).
# TRIVY, TRIVY_CACHE as tv.sh. berry: BERRY_JS=<yarn.js>. Refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PM=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8761}; HAPI=${HAPI:-$HERE/../hapi.py}
PKG=${PKG:-minimist@1.2.5}; PN=${PKG%@*}; PV=${PKG##*@}
export HAPI_VULNS=${HAPI_VULNS:-'{"GHSA-xvch-5gv4-984h":{"cves":["CVE-2021-44906"],"summary":"s","severity":"critical","description":"d"}}'}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 DO_NOT_TRACK=1 CI=1
export BUN_INSTALL_CACHE_DIR=$W/cache/bun npm_config_cache=$W/cache/npm YARN_CACHE_FOLDER=$W/cache/yarn npm_config_store_dir=$W/cache/pnpm XDG_CACHE_HOME=$W/cache/xdg
cd "$W"
case $PM in
  npm)   PMF="npm@$(npm --version)";   INST="npm install --no-audit --no-fund";;
  pnpm)  PMF="pnpm@$(pnpm --version)"; INST="pnpm install";;
  yarn1) PMF="yarn@$(yarn --version)"; INST="yarn install";;
  bun)   PMF="bun@$(bun --version)";   INST="bun install";;
  berry) Y="node ${BERRY_JS:?path to yarn.js}"; PMF="yarn@$($Y --version)"; INST="$Y install"; export HAPI_BERRY=$BERRY_JS;;
  *) echo "unknown tool $PM"; exit 2;;
esac
python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
UUID=$(awk '{print $1; exit}' "$W/api.out")
sp() { env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-700:].replace('\n','\n    stdout: '))
    sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -6 | cut -c1-500 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
mark() { local f; f=$(cd "$W/proj" && node -e 'try{console.log(require.resolve(process.argv[1]+"/package.json"))}catch(e){console.log("")}' $PN 2>/dev/null); f=${f%/package.json}/index.js; [ -e "$f" ] && (grep -q 'socket-patched' "$f" && echo PATCHED || echo upstream) || echo absent; }
mkdir -p proj && cd proj && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"%s","dependencies":{"%s":"%s"}}\n' "$PMF" $PN $PV > package.json
[ $PM = berry ] && printf 'nodeLinker: node-modules\nenableTelemetry: false\nenableImmutableInstalls: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml
printf 'node_modules/\n' > .gitignore
$INST > "$W/inst.log" 2>&1; echo "== $PMF, $PKG, $MODE; install exit $?; installed copy: $(mark)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
"$HERE/tv.sh" before "$W/proj"
if [ $MODE = agent ]; then
  F=$(node -e 'console.log(require.resolve(process.argv[1]+"/package.json"))' $PN); F=${F%/package.json}/index.js
  STAGE_VULNS=$HAPI_VULNS python3 "$HERE/../stage.py" "$W/proj" "a0000000-1111-4111-8111-0000000000aa=pkg:npm/$PN@$PV=package/index.js=$F=\n/* socket-patched */\n" > /dev/null
  "$BIN" apply --offline --cwd "$W/proj" > "$W/o.txt" 2>&1; echo "  \$ socket-patch apply --offline (a staged record)   exit $?; $(tail -1 "$W/o.txt")"
else sp scan --mode $MODE --yes --json; fi
$INST > "$W/inst2.log" 2>&1; echo "  \$ ${INST} after: exit $?; installed copy: $(mark)"
LOCK=$(ls package-lock.json pnpm-lock.yaml yarn.lock bun.lock 2>/dev/null | head -1)
echo "  the lock's $PN: $(grep -n -A5 "$PN" $LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version' | head -5 | tr -s ' ' | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-420)"
"$HERE/tv.sh" after "$W/proj"
sp vex --output socket.vex.json
python3 - socket.vex.json <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print('    no document:', e); sys.exit()
for s in d.get('statements',[]):
    v=s.get('vulnerability',{})
    print('    statement:', s.get('status'), v.get('name'), v.get('aliases'), 'products:', [p.get('@id') for p in s.get('products',[])], 'subcomponents of the first:', [c.get('@id') for c in (s.get('products') or [{}])[0].get('subcomponents',[])])
PY
"$HERE/tv.sh" with-vex "$W/proj" socket.vex.json
