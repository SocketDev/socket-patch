#!/bin/bash
# usage: rows.sh <socket-patch binary> <work dir> <vlt.js> [<name>@<version>=<patched file>]   env: PORT (18741), VLT_JSON
# A vlt project on one registry dependency with a `bin`, a vendored scan, a commit, then the installs a user or CI
# runs, with `git status` after each. Default package: json5@2.2.1 (bin lib/cli.js, mode 0644 in the tarball).
# Control: he@1.2.0=he.js (bin/he is 0755 in the tarball). ../hapi.py is the patch service. VLT_JSON is written as the
# project's vlt.json: vlt 1.2.0 and 1.5.0 need '{"config":{"registries":{"npm":"https://registry.npmjs.org/"}}}' here.
BIN=$1; W=$2; VLT="node $3"; SPEC=${4:-json5@2.2.1=lib/index.js}; PORT=${PORT:-18741}
HERE=$(cd "$(dirname "$0")" && pwd); PKG=${SPEC%%=*}; NAME=${PKG%@*}; VER=${PKG##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
REG="--registry=https://registry.npmjs.org/"; G="git -c user.name=t -c user.email=t@example.invalid"
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; HAPI_SEED=$1 python3 $HERE/../hapi.py $PORT $W/hapi.log $SPEC > $W/hapi$1.out 2>&1 & HPID=$!
  for i in $(seq 120); do [ -s $W/hapi$1.out ] && break; sleep 0.5; done; sleep 1; }
st() { echo "    git status: [$(git status --short | tr '\n' ' ')]$(git diff --summary | sed 's/^/ /' | cut -c1-60 | tr '\n' ' ')"; }
scan() { $BIN scan --mode vendored --yes --json $API > $W/$1.json 2>/dev/null; echo "    scan exit $?: $(python3 -c "
import json; e=json.load(open('$W/$1.json')); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, [ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')])")"; }
modes() { git ls-files -s .socket | grep -v 'socket-patch.vendor.json\|\.git' | awk '{print $1}' | sort | uniq -c | tr '\n' ' '; }
rm -rf $W/proj $W/clone* $W/rowB; mkdir -p $W/proj; cd $W/proj
printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "%s": "%s"\n  }\n}\n' $NAME $VER > package.json
[ -n "$VLT_JSON" ] && printf '%s\n' "$VLT_JSON" > vlt.json
echo "== vlt $($VLT --version), $PKG"; $VLT install $REG > $W/i0.log 2>&1; echo " install: exit $?"
git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
serve 0; echo " vendored scan:"; scan s1; $G add -A; $G commit -qm vendored; echo "    committed modes: $(modes)"
echo " vlt install (the scan's own remedy):"; $VLT install $REG > $W/i1.log 2>&1; echo "    exit $?"; st
for c in "vendor --check" "scan --mode vendored --yes"; do $BIN $c --json $API > $W/c.json 2>/dev/null; echo "    socket-patch $c: exit $?"; done
for how in "ci" "install --frozen-lockfile"; do echo " a fresh clone of the vendored commit, vlt $how:"; rm -rf $W/clone; git clone -q $W/proj $W/clone
  (cd $W/clone && $VLT $how $REG > $W/ci.log 2>&1; echo "    exit $?"; st; git diff --exit-code > /dev/null; echo "    git diff --exit-code: $?"); done
echo " the user commits the mode change:"; cp -r $W/proj $W/rowB; cd $W/rowB; $G commit -qam mode; echo "    committed modes: $(modes)"
scan s2; st; $BIN repair --json $API > $W/r.json 2>/dev/null; echo "    repair exit $?"; st
rm -rf $W/clone; git clone -q . $W/clone; (cd $W/clone && $VLT ci $REG > $W/ci.log 2>&1; echo "    a fresh clone, vlt ci: exit $?"; st)
echo " a newer patch of the same release:"; serve 1; scan s3; $G add -A; $G commit -qm newer; echo "    committed modes: $(modes)"
$VLT install $REG > $W/i3.log 2>&1; echo "    vlt install: exit $?"; st
kill $HPID 2>/dev/null
