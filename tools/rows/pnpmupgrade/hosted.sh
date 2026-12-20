#!/bin/bash
# hosted.sh <work> [dep|trans]     env: BIN, PORT, ROW_HOME (../migrate/sp.sh), PNPM8 (a pnpm 8 pnpm.cjs)
# A hosted pin written into a pnpm 8 lock (lockfileVersion 6.0), then pnpm 10
# rewrites the lock as 9.0 (`pnpm install --no-frozen-lockfile`). Then `list`,
# `vex`, a dry and a wet hosted scan, `rollback`, and pnpm 10's frozen install
# in a fresh copy with a cold store. SCAN2=0 skips the wet scan before the undo.
# `trans` patches a transitive package (ms below debug) instead of a direct one.
# Start `hapi.py $PORT <log> left-pad@1.3.0 ms@2.1.2`.
set -u
W=$1; KIND=${2:-dep}; here=$(cd "$(dirname "$0")" && pwd); export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
d=$W/hosted-$KIND${SCAN2:+-noscan}; rm -rf "$d" "$W/store"; mkdir -p "$d"; cd "$d"
if [ $KIND = dep ]; then PKG=left-pad; FILE=index.js; echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}}' > package.json
else PKG=ms; FILE=index.js; echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"debug":"4.3.4"}}' > package.json; fi
sp() { "$here/../migrate/sp.sh" "$d" "$@"; }
p8() { node "${PNPM8:?}" "$@"; }
names() { echo "    pnpm-lock.yaml: lockfileVersion $(grep -m1 lockfileVersion pnpm-lock.yaml | tr -d "'" | awk '{print $2}'), $(grep -c "127.0.0.1:$PORT" pnpm-lock.yaml) line(s) name the patch server; package.json: $(grep -c "127.0.0.1:$PORT" package.json); pnpm-workspace.yaml: $([ -f pnpm-workspace.yaml ] && grep -c "127.0.0.1:$PORT" pnpm-workspace.yaml || echo none); .npmrc: $([ -f .npmrc ] && wc -l < .npmrc || echo none)"
          [ -f node_modules/$PKG/$FILE ] || [ -d node_modules/.pnpm ] && echo "    installed $PKG: $(head -c 22 $(ls -d node_modules/.pnpm/$PKG@*/node_modules/$PKG/$FILE 2>/dev/null | head -1) 2>/dev/null | head -1)"; }
p8 install --silent 2>&1 | tail -2
echo "== pnpm 8.15.9, hosted scan ($KIND: $PKG)"; sp scan --mode hosted --yes | grep -v '^$\|Saved about\|Next steps\|Commit \|to update the installed' | cut -c1-300 | head -8; names
cp pnpm-lock.yaml $W/lock-v6-pinned.yaml
p8 install --frozen-lockfile --silent 2>&1 | tail -2; names
echo "== pnpm 10 rewrites the lock"; pnpm install --no-frozen-lockfile 2>&1 | grep -i 'warn\|err\|done\|lockfile' | cut -c1-200 | head -5; names
grep -n "$PKG" pnpm-lock.yaml | cut -c1-230 | head -8
cp pnpm-lock.yaml $W/lock-v9-moved.yaml; cp package.json $W/package-moved.json
echo "-- list"; sp list | cut -c1-300 | head -6
echo "-- vex"; sp vex -O $W/vex.json | cut -c1-300 | head -4; python3 -c "import json;print('    statements:',len(json.load(open('$W/vex.json')).get('statements',[])))" 2>/dev/null
echo "-- scan --mode hosted --dry-run"; sp scan --mode hosted --dry-run | grep -v '^$\|Would save about' | cut -c1-300 | head -6
if [ "${SCAN2:-1}" = 1 ]; then echo "-- scan --mode hosted --yes"; sp scan --mode hosted --yes | grep -v '^$\|Saved about\|Next steps\|Commit \|to update the installed' | cut -c1-300 | head -6; names
  cmp -s pnpm-lock.yaml $W/lock-v9-moved.yaml && echo "    the lock: as pnpm 10 wrote it" || { echo "    the lock differs from what pnpm 10 wrote:"; diff $W/lock-v9-moved.yaml pnpm-lock.yaml | head -10 | cut -c1-220 | sed 's/^/      /'; }; fi
echo "-- a frozen install by pnpm 10, fresh copy, cold store (before the undo)"; rm -rf $W/fz $W/store; mkdir $W/fz; cp package.json pnpm-lock.yaml $W/fz/; [ -f pnpm-workspace.yaml ] && cp pnpm-workspace.yaml $W/fz/; [ -f .npmrc ] && cp .npmrc $W/fz/
(cd $W/fz && pnpm install --frozen-lockfile --store-dir $W/store 2>&1 | grep -i 'err\|done\|warn' | cut -c1-220 | head -4; echo "    installed $PKG: $(head -c 22 $(ls -d node_modules/.pnpm/$PKG@*/node_modules/$PKG/$FILE 2>/dev/null | head -1) 2>/dev/null | head -1)")
echo "-- rollback --yes"; sp rollback --yes | cut -c1-420 | head -6; names
echo "-- rollback --yes, again"; sp rollback --yes | cut -c1-200 | head -3
echo "-- list"; sp list | cut -c1-300 | head -3
echo "-- a frozen install by pnpm 10, fresh copy, cold store (after the undo)"; rm -rf $W/fz $W/store; mkdir $W/fz; cp package.json pnpm-lock.yaml $W/fz/; [ -f pnpm-workspace.yaml ] && cp pnpm-workspace.yaml $W/fz/; [ -f .npmrc ] && cp .npmrc $W/fz/
(cd $W/fz && pnpm install --frozen-lockfile --store-dir $W/store 2>&1 | grep -i 'err\|done\|warn' | cut -c1-220 | head -4; echo "    installed $PKG: $(head -c 22 $(ls -d node_modules/.pnpm/$PKG@*/node_modules/$PKG/$FILE 2>/dev/null | head -1) 2>/dev/null | head -1)")
echo "-- the lock against a pnpm 10 lock of the unpatched project"; rm -rf $W/ref; mkdir $W/ref; cp package.json $W/ref/; (cd $W/ref && pnpm install --lockfile-only --silent 2>&1 | tail -1); cmp -s pnpm-lock.yaml $W/ref/pnpm-lock.yaml && echo "    identical" || { echo "    differs:"; diff $W/ref/pnpm-lock.yaml pnpm-lock.yaml | head -12 | cut -c1-220 | sed 's/^/      /'; }
