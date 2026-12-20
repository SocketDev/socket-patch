#!/bin/bash
# row.sh <work-dir> <vendored|hosted> <step...>
# A Yarn 1 project patched (left-pad@1.3.0), then moved to Yarn berry: the same
# lock name, a new format. Berry reads the v1 lock as hints and writes its own.
# Steps after the move, each on the state the last one left:
#   check vex list dry scan rollback remove revert install frozen status
# env: BIN, PORT, ROW_HOME (see ../migrate/sp.sh), YBJS (a berry yarn.js);
# PIN=1 writes "packageManager": "yarn@1.22.22" before the first scan (the
# documented way to silence the migration warning). Start
# `HAPI_BERRY=$YBJS hapi.py $PORT <log> left-pad@1.3.0` first.
set -u
W=$1; MODE=$2; shift 2; here=$(cd "$(dirname "$0")" && pwd)
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
d=$W/y1-berry-$MODE${PIN:+-pin}; rm -rf "$d"; mkdir -p "$d"; cd "$d"
if [ -n "${PIN:-}" ]; then pm=',"packageManager":"yarn@1.22.22"'; else pm=; fi
echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}'"$pm"'}' > package.json
yarn install --silent 2>&1 | grep -v '^warning' | head -3
git init -q . && printf 'node_modules\n.yarn/cache\n.yarn/install-state.gz\n' > .gitignore
git add -A && git -c user.email=a@b -c user.name=a commit -qm "yarn 1"
sp() { "$here/../migrate/sp.sh" "$d" "$@"; }
yb() { node "$YBJS" "$@"; }
names() { echo "    yarn.lock: $(head -c 300 yarn.lock | grep -c '__metadata') berry header(s), $(grep -c '\.socket/vendor/npm\|/patch/npm/\|127\.0\.0\.1' yarn.lock) line(s) name the patch; package.json: $(grep -c 'resolutions\|socket' package.json) line(s)"
          echo "    artifact: $(ls .socket/vendor/npm/*/*.tgz >/dev/null 2>&1 && echo kept || echo none); .socket: $(find .socket -type f 2>/dev/null | sed 's#.*/\([^/]*\)$#\1#' | sort | tr '\n' ' ')"
          [ -f node_modules/left-pad/index.js ] && echo "    installed: $(head -c 22 node_modules/left-pad/index.js | head -1)"; }
echo "== yarn 1, $MODE scan"; sp scan --mode $MODE --yes | cut -c1-400 | head -12; names
git add -A && git -c user.email=a@b -c user.name=a commit -qm "patched under yarn 1"
echo "== the move to berry ($(yb --version))"
sed -i 's/,"packageManager":"yarn@1.22.22"//' package.json
printf 'nodeLinker: node-modules\nenableGlobalCache: false\nunsafeHttpWhitelist: ["127.0.0.1"]\nenableTelemetry: false\n' > .yarnrc.yml
rm -rf node_modules; YARN_ENABLE_IMMUTABLE_INSTALLS=false yb install 2>&1 | grep -v 'YN0013\|YN0019' | cut -c1-200 | tail -8; names
git add -A && git -c user.email=a@b -c user.name=a commit -qm "moved to berry"
for step in "$@"; do
  case $step in
    check) echo "-- vendor --check"; sp vendor --check | cut -c1-400 | head -8;;
    vex) echo "-- vex"; sp vex -O "$W/vex.json" | cut -c1-400 | head -6; [ -f "$W/vex.json" ] && echo "    statements: $(grep -c '"status"' "$W/vex.json")"; rm -f "$W/vex.json";;
    list) echo "-- list"; sp list | cut -c1-300 | head -8;;
    dry) echo "-- scan --mode $MODE --dry-run"; sp scan --mode $MODE --dry-run | cut -c1-400 | head -8;;
    scan) echo "-- scan --mode $MODE --yes"; sp scan --mode $MODE --yes | cut -c1-400 | head -12; names;;
    rollback) echo "-- rollback --yes"; sp rollback --yes | cut -c1-400 | head -8; names;;
    remove) echo "-- remove pkg:npm/left-pad@1.3.0 --yes"; sp remove pkg:npm/left-pad@1.3.0 --yes | cut -c1-400 | head -8; names;;
    revert) echo "-- vendor --revert"; sp vendor --revert | cut -c1-400 | head -8; names;;
    install) echo "-- yarn install (berry)"; rm -rf node_modules; YARN_ENABLE_IMMUTABLE_INSTALLS=false yb install 2>&1 | grep -v 'YN0013\|YN0019' | cut -c1-200 | tail -4; names;;
    frozen) echo "-- yarn install --immutable (berry, a clean tree)"; rm -rf node_modules .yarn/cache; yb install --immutable 2>&1 | grep -v 'YN0013\|YN0019' | cut -c1-200 | tail -4; names;;
    status) echo "-- git status"; git status --short | head -10; echo "    lock head: $(head -4 yarn.lock | tr '\n' '|')";;
  esac
done
