#!/bin/bash
# js.sh <new-work-dir> <cli> <npm|pnpm|yarn1|bun|berry> <vendored|hosted>: does the tool's own audit
# still name a package after a scan pins it? One project on PKG (default minimist@1.2.5, which has a
# live advisory), locked and installed by the real tool; the tool's audit before the scan (the
# control); the scan in <mode> against ../hapi.py; a reinstall; the audit again; `vex`.
# Prints each audit's exit and whether its output names the package.
# HAPI=<path to hapi.py> (default ../hapi.py). berry: BERRY_JS=<path to yarn.js> (npm i @yarnpkg/cli-dist); the project gets unsafeHttpWhitelist.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PM=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8751}; HAPI=${HAPI:-$HERE/../hapi.py}
PKG=${PKG:-minimist@1.2.5}; PN=${PKG%@*}; PV=${PKG##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 DO_NOT_TRACK=1 CI=1
export BUN_INSTALL_CACHE_DIR=$W/cache/bun npm_config_cache=$W/cache/npm YARN_CACHE_FOLDER=$W/cache/yarn npm_config_store_dir=$W/cache/pnpm XDG_CACHE_HOME=$W/cache/xdg
cd "$W"
case $PM in
  npm)   PMF="npm@$(npm --version)";   INST="npm install --no-audit --no-fund"; AUDIT="npm audit";;
  pnpm)  PMF="pnpm@$(pnpm --version)"; INST="pnpm install";  AUDIT="pnpm audit";;
  yarn1) PMF="yarn@$(yarn --version)"; INST="yarn install";  AUDIT="yarn audit";;
  bun)   PMF="bun@$(bun --version)";   INST="bun install";   AUDIT="bun audit";;
  berry) Y="node ${BERRY_JS:?path to yarn.js}"; PMF="yarn@$($Y --version)"; INST="$Y install"; AUDIT="$Y npm audit"; export HAPI_BERRY=$BERRY_JS;;
  *) echo "unknown tool $PM"; exit 2;;
esac
python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
sp() { env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-900:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -6 | cut -c1-500 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
audit() { # audit <label>
  local out rc; out=$(cd "$W/proj" && $AUDIT 2>&1); rc=$?
  local names=no; printf '%s' "$out" | grep -q -i "$PN" && names=yes
  echo "  [$1] \$ ${AUDIT##*/}   exit $rc; names $PN: $names; $(printf '%s' "$out" | grep -i -E 'vulnerabilit|No known|found|advisor|error|ERR' | head -3 | tr -s ' ' | tr '\n' '|' | cut -c1-300)"
  printf '%s\n' "$out" > "$W/audit-$1.log"
}
mark() { local f; f=$(cd "$W/proj" && node -e 'try{console.log(require.resolve(process.argv[1]+"/package.json"))}catch(e){console.log("")}' $PN 2>/dev/null); f=${f%/package.json}/index.js; [ -e "$f" ] && (grep -q 'socket-patched' "$f" && echo PATCHED || echo upstream) || echo absent; }
mkdir -p proj && cd proj && git init -q .
printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"%s","dependencies":{"%s":"%s"}}\n' "$PMF" $PN $PV > package.json
[ $PM = berry ] && printf 'nodeLinker: node-modules\nenableTelemetry: false\nenableImmutableInstalls: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml
printf 'node_modules/\n' > .gitignore
$INST > "$W/inst.log" 2>&1; echo "== $PMF, $PKG, $MODE; install exit $?; installed copy: $(mark)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
audit before
sp scan --mode $MODE --yes --json
$INST > "$W/inst2.log" 2>&1; echo "  \$ ${INST} after the scan: exit $?; installed copy: $(mark)"
LOCK=$(ls package-lock.json pnpm-lock.yaml yarn.lock bun.lock 2>/dev/null | head -1)
echo "  the lock's $PN: $(grep -n -A5 "$PN" $LOCK | grep -i 'resolved\|resolution\|tarball\|file:\|127.0.0.1\|version' | head -5 | tr -s ' ' | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-500)"
audit after
sp vex --product pkg:npm/app@1.0.0 -O -
