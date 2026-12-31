#!/bin/bash
# usage: rows.sh <socket-patch binary> <work dir> <vlt.js>
#   env: PORT (18751), SPEC (is-odd@3.0.1), DEPS ('{"is-number":"^7.0.0"}': merged into the patched package.json's
#        dependencies, null drops one), WATCH (is-number: the dependency whose installed version each step prints),
#        REMEDY (update: the vlt command run after the scan; the warning prints `vlt update`, the reinstall note
#        `vlt install`), STOP (1: end after the scan commit's `vlt ci`), VLT_JSON (written as vlt.json: vlt 1.2.0 and 1.5.0 need the registries object)
# A vlt project on one direct registry dependency, vendored with a patch that rewrites that package's own dependencies
# (../hapi.py with HAPI_DEPS). Then: `vlt ci` on the scan's commit, the remedy, what is installed and whether the
# package loads, the check, a second scan, a fresh clone under `vlt ci`, each undo from the remedy's commit against
# the pre-scan files (then `vlt ci` and `vlt install` of the undone files), and a newer patch.
BIN=$1; W=$2; VLT="node $3"; SPEC=${SPEC:-is-odd@3.0.1}; DEPS=${DEPS:-'{"is-number":"^7.0.0"}'}; PORT=${PORT:-18751}
WATCH=${WATCH:-is-number}; REMEDY=${REMEDY:-update}
HERE=$(cd "$(dirname "$0")" && pwd); NAME=${SPEC%@*}; VER=${SPEC##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
REG="--registry=https://registry.npmjs.org/"; G="git -c user.name=t -c user.email=t@example.invalid"
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; HAPI_DEPS=$DEPS HAPI_SEED=$1 python3 $HERE/../hapi.py $PORT $W/hapi.log $SPEC > $W/hapi$1.out 2>&1 & HPID=$!
  for i in $(seq 120); do [ -s $W/hapi$1.out ] && break; sleep 0.5; done; sleep 1; }
st() { echo "    git status: [$(git status --short | grep -v ' \.socket/' | tr '\n' ' ')$(git status --short | grep -c ' \.socket/') under .socket/]"; }
env_() { python3 - "$1" <<'PY'
import json,sys
e=json.load(open(sys.argv[1]))
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')}))
PY
}
sp() { local out=$W/$1.json; shift; $BIN "$@" --json $API > $out 2> $out.err; echo "    socket-patch $*: exit $? $(env_ $out 2>/dev/null)"; }
has() { for d in node_modules/$WATCH node_modules/.vlt/*/node_modules/$WATCH; do [ -f $d/package.json ] && node -p "require('./$d/package.json').version"; done 2>/dev/null | sort -u | tr '\n' ' '; }
load() { node -e "require('$NAME'); console.log('loads')" 2>&1 | grep -m1 -E 'loads|Cannot find module|Error' | cut -c1-70; }
state() { echo "    $WATCH installed: [$(has)]; require('$NAME'): $(load); $NAME declares: $(node -p "JSON.stringify(require('$NAME/package.json').dependencies||{})" 2>/dev/null); lock edges from $NAME: [$(grep -E "$NAME(@[0-9.]+)? [a-z-]+\":" vlt-lock.json | sed -E 's/^ *"[^ ]* ([^"]*)": "([a-z]+ [^ ]+) .*/\1 \2/' | tr '\n' ';')]"; }
rm -rf $W/proj $W/clone* $W/undo* $W/newer; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "%s": "%s"\n  }\n}\n' $NAME $VER > package.json
[ -n "$VLT_JSON" ] && printf '%s\n' "$VLT_JSON" > vlt.json
echo "== vlt $($VLT --version), $SPEC, the patch sets dependencies $DEPS, remedy: vlt $REMEDY"; $VLT install $REG > $W/i0.log 2>&1; echo " install: exit $?"; state
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
serve 0; echo " vendored scan:"; sp s1 scan --mode vendored --yes; $G add -A; $G commit -qm vendored
echo " a fresh clone of the scan's commit, vlt ci:"; rm -rf $W/clone0; git clone -q $W/proj $W/clone0
(cd $W/clone0 && $VLT ci $REG > $W/ci0.log 2>&1; echo "    exit $? $(grep -m1 -i 'out of sync\|fetch failed' $W/ci0.log | cut -c1-90)"; st; state)
[ -n "$STOP" ] && { kill $HPID 2>/dev/null; exit 0; }
echo " in the project, vlt $REMEDY:"; $VLT $REMEDY $REG > $W/u1.log 2>&1; echo "    exit $?"; st; state
$G add -A; $G commit -q --allow-empty -m remedy
sp c1 vendor --check; sp s2 scan --mode vendored --yes; st
echo " a fresh clone of the remedy's commit, vlt ci:"; rm -rf $W/clone; git clone -q $W/proj $W/clone
(cd $W/clone && $VLT ci $REG > $W/ci.log 2>&1; echo "    exit $?"; st; state)
for undo in "vendor --revert" "rollback" "remove pkg:npm/$NAME@$VER"; do n=$(echo $undo | tr -c 'a-z' '_' | cut -c1-12); echo " undo from the remedy's commit: $undo"; rm -rf $W/undo_$n; cp -r $W/proj $W/undo_$n
  (cd $W/undo_$n; sp u_$n $undo
   python3 - $W/u_$n.json <<'PY'
import json,sys
e=json.load(open(sys.argv[1]))
for ev in e.get('events',[]):
    if ev.get('errorCode') and 'reinstall' in ev.get('errorCode'): print('    note:', (ev.get('error') or ev.get('reason') or ev.get('detail') or '')[:260])
PY
   for f in package.json vlt-lock.json; do git diff --quiet HEAD~2 -- $f && echo "    $f: as before the scan" || echo "    $f: differs from before the scan ($(git diff --stat HEAD~2 -- $f | tail -1 | sed 's/^ *//'))"; done
   rm -rf node_modules; $VLT ci $REG > $W/uci_$n.log 2>&1; echo "    vlt ci of the undone files: exit $?"; state
   $VLT install $REG > $W/uin_$n.log 2>&1; echo "    then vlt install: exit $?"; state
   git diff --quiet HEAD~2 -- vlt-lock.json && echo "    vlt-lock.json: as before the scan" || echo "    vlt-lock.json: still differs from before the scan"); done
echo " a newer patch of the same release, after the remedy:"; serve 1; cp -r $W/proj $W/newer; cd $W/newer; sp s3 scan --mode vendored --yes; st
sp c3 vendor --check; rm -rf node_modules; $VLT ci $REG > $W/nci.log 2>&1; echo "    vlt ci: exit $?"; state
kill $HPID 2>/dev/null
