#!/bin/bash
# longkey.sh <cli> <hapi-port> <new-work-dir> <members> [hosted|vendored|agent]:
# a Yarn berry workspace whose members each ask for left-pad by another
# range (`>=0.0.<n>`), all resolved to 1.3.0. LONG=<package> and
# LONGBASE=<range prefix> name another package for the members,
# ROOTDEPS=<json> gives the root dependencies of its own (the package the
# service patches, when it is not the long-keyed one), RC=<line> adds a
# line to .yarnrc.yml and SHOW=<file under node_modules> is the file whose
# first line is printed. CUT=<descriptor> prints whether the long key still
# names it, before and after the scan. Berry spells a lock key
# longer than 1024 characters as a YAML complex key (`? "<descriptors>"`,
# a lone `:`, the body); about 45 members get there, 20 do not (the
# control). Then the scan in the mode, what it reports, the lock's diff,
# `yarn install --immutable`, the installed file's first line, `vex`, and
# the undo.
# Needs `../hapi.py <port> <log> left-pad@1.3.0` started with
# HAPI_BERRY=<yarn.js>, and YBJS=<yarn.js> here. Deletes nothing: the work
# directory must not exist yet.
set -u
SP=$(realpath "$1"); PORT=$2; N=$4; MODE=${5:-hosted}; YB=${YBJS:?yarn.js of a berry release}
[ -e "$3" ] && { echo "$3 exists: name a new work directory"; exit 2; }
W=$(mkdir -p "$3" && cd "$3" && pwd); P=$W/proj; mkdir -p "$P/packages"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
yb() { (cd "$P" && env -u CI YARN_GLOBAL_FOLDER="$W/global" YARN_ENABLE_TELEMETRY=0 node "$YB" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-330 | sed 's/^/    /'; }
LONG=${LONG:-left-pad}; LONGBASE=${LONGBASE:->=0.0.}; SHOW=${SHOW:-left-pad/index.js}
printf '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":%s}\n' "${ROOTDEPS:-{\}}" > "$P/package.json"
for i in $(seq 1 "$N"); do mkdir -p "$P/packages/m$i"
  printf '{"name":"m%s","version":"1.0.0","private":true,"dependencies":{"%s":"%s%s"}}\n' "$i" "$LONG" "$LONGBASE" "$i" > "$P/packages/m$i/package.json"; done
printf 'nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n%s\n' "${RC:-}" > "$P/.yarnrc.yml"; : > "$P/yarn.lock"
yb install > "$W/install.log" 2>&1 || { echo "install failed"; tail -5 "$W/install.log"; exit 1; }
cp "$P/yarn.lock" "$W/yarn.lock.before"; cp "$P/package.json" "$W/package.json.before"
keyline=$(grep -n "^[?\" ]*$LONG@npm:" "$P/yarn.lock" | head -1 | cut -d: -f1)
echo "== $N members, berry $(yb --version), $MODE"
echo "  the $LONG key: $(sed -n "${keyline}p" "$P/yarn.lock" | wc -c) bytes, starts $(sed -n "${keyline}p" "$P/yarn.lock" | cut -c1-34)…, next line: '$(sed -n "$((keyline+1))p" "$P/yarn.lock")'"
env_summary() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('no envelope', x); sys.exit()
print('status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for w in e.get('warnings',[]): print('  warning', w.get('code'), (w.get('message') or '')[:300])
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') not in (None,'skipped'): print('  event', ev.get('action'), ev.get('purl'), ev.get('errorCode'), (ev.get('error') or ev.get('message') or '')[:300])
" "$1"; }
first() { echo "  node_modules/$SHOW line 1: $(head -1 "$P/node_modules/$SHOW" 2>/dev/null | cut -c1-60)"; }
lockdiff() { echo "  yarn.lock against the lock before: $(cmp -s "$P/yarn.lock" "$W/yarn.lock.before" && echo unchanged || echo "changed ($(diff "$W/yarn.lock.before" "$P/yarn.lock" | grep -c '^[<>]') lines)")   package.json: $(cmp -s "$P/package.json" "$W/package.json.before" && echo unchanged || echo changed)"; }
immutable() { out=$(yb install --immutable 2>&1); echo "  \$ yarn install --immutable   exit=$?"; printf '%s\n' "$out" | grep -i 'YN0028\|YN0001\|error\|➤ YN0000: · Done\|Failed' | short | head -8; }
vexrow() { v=$(cd "$P" && "$SP" vex $API --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ socket-patch vex   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; grep -v 'api-token\|Got: tok' "$W/vex.err" | short | head -4; }
# CUT=<descriptor>: is it still named in the long key, and is node-gyp's entry still in the lock?
cutrow() { [ -n "${CUT:-}" ] && echo "  the $LONG key names $CUT: $(grep "^[?\" ]*$LONG@npm:" "$P/yarn.lock" | grep -c -- "$CUT")   node-gyp entries: $(grep -c '^"node-gyp@npm:' "$P/yarn.lock")"; }
cutrow
case $MODE in
  agent)
    (cd "$P" && "$SP" scan --mode agent --yes --json $API > "$W/s.json" 2> "$W/s.err"); echo "  \$ socket-patch scan --mode agent --yes   exit=$?"; env_summary "$W/s.json" | short; grep -v 'api-token' "$W/s.err" | short | head -5
    first; lockdiff; vexrow
    (cd "$P" && "$SP" rollback --json $API > "$W/u.json" 2> "$W/u.err"); echo "  \$ socket-patch rollback   exit=$?"; env_summary "$W/u.json" | short; first ;;
  *)
    (cd "$P" && "$SP" scan --mode "$MODE" --yes --json $API > "$W/s.json" 2> "$W/s.err"); echo "  \$ socket-patch scan --mode $MODE --yes   exit=$?"; env_summary "$W/s.json" | short; grep -v 'api-token' "$W/s.err" | short | head -5
    lockdiff; cutrow; immutable; first; vexrow
    out=$(yb install 2>&1); echo "  \$ yarn install   exit=$?"; first; lockdiff
    (cd "$P" && "$SP" rollback --json $API > "$W/u.json" 2> "$W/u.err"); echo "  \$ socket-patch rollback   exit=$?"; env_summary "$W/u.json" | short; grep -v 'api-token' "$W/u.err" | short | head -5
    lockdiff; immutable; first ;;
esac
