#!/bin/bash
# bunagent.sh <cli> <work> <linker: hoisted|isolated> : an agent-mode record for ms@2.1.3 in a Bun workspace
# (root and one member depend on it), with the `bun` on PATH. apply --offline, the copies that hold the patch,
# a clean reinstall, apply again, apply --check, vex, rollback. Prints exit codes and summaries.
SP=$(realpath "$1"); W=$(realpath -m "$2"); L=$3; STAGE=${STAGE:-$(cd "$(dirname "$0")/.." && pwd)/stage.py}
rm -rf "$W"; mkdir -p "$W/proj/packages/a"; cd "$W/proj"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 BUN_INSTALL_CACHE_DIR=$W/cache HOME=$W/home; mkdir -p $HOME
echo '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3","supports-color":"7.2.0"}}' > package.json
echo '{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}' > packages/a/package.json
bun install --linker $L > $W/install.log 2>&1; echo "== bun $(bun --version) --linker $L: install exit $?; $(ls -a node_modules | grep -c . ) entries in node_modules; .bun store: $([ -d node_modules/.bun ] && echo yes || echo no)"
first=$(find node_modules -path '*/ms/index.js' | sort | head -1)
python3 $STAGE . a0000000-1111-4111-8111-00000000000a=pkg:npm/ms@2.1.3=package/index.js=$first='\n// socket-patched\n' > /dev/null
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('     not json:', open('$1').read()[:200].replace(chr(10),' ')); sys.exit()
er=e.get('error') or {}
print('     status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, ('error '+str(er.get('code'))) if er else '', [ (ev.get('action'), ev.get('errorCode')) for ev in e.get('events',[]) ][:6])"; }
copies() { echo "     copies of ms/index.js: $(find node_modules packages -path '*/ms/index.js' 2>/dev/null | wc -l) paths, $(find node_modules packages -path '*/ms/index.js' 2>/dev/null | xargs -r stat -L -c %i | sort -u | wc -l) inodes, patched: $(find node_modules packages -path '*/ms/index.js' 2>/dev/null | xargs -r grep -l 'socket-patched' | wc -l); cache copy patched: $(grep -rl 'socket-patched' $W/cache 2>/dev/null | wc -l)"; }
run() { n=$1; shift; "$SP" "$@" > $W/$n.json 2> $W/$n.err; echo "-- $*: exit $?"; summ $W/$n.json; }
run apply1 apply --offline --json; copies
run check1 apply --check --offline --json
rm -rf node_modules packages/a/node_modules; bun install --linker $L --frozen-lockfile > $W/reinstall.log 2>&1; echo "-- clean frozen reinstall: exit $?"; copies
run apply2 apply --offline --json; copies
"$SP" vex --offline -O $W/vex.json > $W/vex.out 2>&1; echo "-- vex: exit $?  $(python3 -c "
import json
try:
    v=json.load(open('$W/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no doc')")"
run rollback rollback --offline --yes --json; copies
