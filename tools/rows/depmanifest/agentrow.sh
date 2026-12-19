#!/bin/bash
# usage: agentrow.sh <work-dir> <cli> [tool...]      tools: npm pnpm bun yarn1 (default: all)
#   env: DEPS (default {"ms":"2.1.3"}), LINE (default: /* socket-patched */ require('ms');)
# Agent mode on a patch that rewrites its package's own package.json: one project per tool depending on
# is-odd@3.0.1, an offline record staged by stage_dep.py, then `apply --offline`, `require('is-odd')`,
# `vex --offline`, the tool's install (does it add the dependency?), and `rollback --offline`.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; shift 2; TOOLS=${*:-npm pnpm bun yarn1}; HERE=$(cd "$(dirname "$0")" && pwd)
DEPS=${DEPS:-'{"ms":"2.1.3"}'}; LINE=${LINE:-"/* socket-patched */ require('ms');"}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
load() { node -e "require('is-odd'); console.log('loads')" 2>&1 | grep -m1 -E 'loads|Cannot find module'; }
inst() { case $1 in
  npm) npm install --no-audit --no-fund --silent --cache "$W/$1-cache" ;;
  pnpm) CI=1 pnpm install --silent --store-dir "$W/$1-store" --config.virtualStoreType=project ;;
  bun) bun install >/dev/null 2>&1 ;;
  yarn1) yarn install --silent --cache-folder "$W/$1-cache" >/dev/null 2>&1 ;;
  esac; }
for t in $TOOLS; do
  cd "$W"; rm -rf $t; mkdir $t; cd $t
  echo '{"name":"app","version":"1.0.0","private":true,"license":"MIT","dependencies":{"is-odd":"3.0.1"}}' > package.json
  inst $t; lock=$(ls package-lock.json pnpm-lock.yaml bun.lock yarn.lock 2>/dev/null | head -1); cp $lock ../$t.lock.orig
  pk=$(readlink -f node_modules/is-odd)
  python3 "$HERE/stage_dep.py" . "$pk" pkg:npm/is-odd@3.0.1 "$DEPS" "$LINE" >/dev/null
  "$SP" apply --offline --json > ../$t-apply.json 2> ../$t-apply.err; code=$?
  echo "== $t agent: apply --offline exit $code $(python3 -c "
import json; e=json.load(open('../$t-apply.json'))
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [(ev.get('action'), ev.get('errorCode')) for ev in e.get('events',[])], [w.get('code') for w in e.get('warnings',[]) or []])")"
  echo "   require: $(load)   installed package.json dependencies: $(node -e "console.log(JSON.stringify(require('$pk/package.json').dependencies))")"
  "$SP" vex --offline > ../$t-vex.json 2> ../$t-vex.err; code=$?
  echo "   vex --offline exit $code: $(python3 -c "
import json
try: v=json.load(open('../$t-vex.json')); print(len(v.get('statements',[])),'statement(s)', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception: print('no doc')") $(grep -m1 -i 'omitting\|^Error' ../$t-vex.err | cut -c1-200)"
  [ $t = npm ] && { npm ls >/dev/null 2>../$t-ls.err; echo "   npm ls exit $? $(grep -m1 -i 'missing\|invalid' ../$t-ls.err | cut -c1-140)"; }
  inst $t; code=$?
  echo "   the tool's install: exit $code lock $(cmp -s $lock ../$t.lock.orig && echo unchanged || echo CHANGED) require: $(load) patched: $(grep -c socket-patched "$pk/index.js")"
  [ $t = yarn1 ] && { yarn check --verify-tree > ../$t-check.log 2>&1; echo "   yarn check --verify-tree exit $? $(grep -m1 -i 'error' ../$t-check.log | cut -c1-140)"; }
  "$SP" rollback --offline --yes --json > ../$t-rb.json 2>&1; echo "   rollback --offline exit $? require: $(load)"
done
