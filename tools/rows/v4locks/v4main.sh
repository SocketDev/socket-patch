#!/bin/bash
# v4main.sh <base-dir> <tool> [row ...]: main's commands over a fresh copy of a project v4.0.0 vendored.
# env: S, PORT (hapi4.py's), PORT2 (a second hapi4.py with HAPI_SEED=1, for the "newer" row), BIN (default sp-main)
set -u
base=$1; T=$2; shift 2; W=$S/work/v4rows; BIN=${BIN:-$S/work/sp-main}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
rows=${*:-check scan listvex rollback revert remove repair apply scan-rollback scan-revert scan-remove}
if [ ! -d "$base/.git" ]; then (cd "$base" && printf 'node_modules\n' > .gitignore && git init -q && git add -A && git -c user.name=t -c user.email=t@t commit -q -m v4); fi
sp() { local port=$1; shift; env -i PATH="$PATH" HOME="$S/work/home" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 CI=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  "$BIN" "$@" --cwd "$d" --api-url http://127.0.0.1:$port --api-token tok --org o --patch-server-url http://127.0.0.1:$port 2>&1 | grep -v 'api-token\|Got: tok\|^$\|does not look like a Socket API token' | cut -c1-${CUT:-330} | head -${HEAD:-10}; echo "   exit=${PIPESTATUS[0]}"; }
run() { echo "-- $*"; sp $PORT "$@"; }
frozen() { local cold; cold=$(mktemp -d $W/cold.XXXX); echo "-- frozen install ($T, cold cache)"
  case $T in
    yarn1) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; YARN_CACHE_FOLDER=$cold/c yarn install --frozen-lockfile --silent 2>&1 | grep -v '^warning' | tail -3; echo "   exit=${PIPESTATUS[0]}");;
    pnpm) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; pnpm install --frozen-lockfile --store-dir $cold/c 2>&1 | grep -v '^$\|Progress\|^Done\|Lockfile is up to date\|^dependencies:\|^+ \|Packages:\|^+*$' | tail -4; echo "   exit=${PIPESTATUS[0]}");;
    pnpm8) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; node $S/work/pm/node_modules/pnpm8/bin/pnpm.cjs install --frozen-lockfile --store-dir $cold/c 2>&1 | grep -v '^$\|Progress\|^Done\|Lockfile is up to date\|^dependencies:\|^+ \|Packages:\|^+*$' | tail -4; echo "   exit=${PIPESTATUS[0]}");;
    berry) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; YARN_ENABLE_TELEMETRY=0 YARN_CACHE_FOLDER=$cold/c YARN_GLOBAL_FOLDER=$cold/g node $S/work/pm/node_modules/y4/bin/yarn.js install --immutable 2>&1 | grep -v 'YN0000: [┌└]\|YN0000: · Yarn\|Resolution step\|Fetch step\|Link step\|Post-resolution\|YN0013\|Completed' | tail -5; echo "   exit=${PIPESTATUS[0]}");;
    bunb) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; BUN_INSTALL_CACHE_DIR=$cold/c bun install --frozen-lockfile 2>&1 | grep -v '^$\|^bun install\|Checked\|^+ \|packages installed' | tail -4; echo "   exit=${PIPESTATUS[0]}");;
    bun) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; BUN_INSTALL_CACHE_DIR=$cold/c bun install --frozen-lockfile 2>&1 | grep -v '^$\|^bun install\|Checked\|^+ \|packages installed' | tail -4; echo "   exit=${PIPESTATUS[0]}");;
    npm) (cd "$d" && mv node_modules $cold/nm-old 2>/dev/null; npm ci --cache $cold/c 2>&1 | grep -i 'err' | head -4; echo "   exit=${PIPESTATUS[0]}");;
  esac
  local any=0; for q in node_modules packages/a/node_modules packages/b/node_modules; do if [ -f "$d/$q/left-pad/index.js" ]; then any=1; echo "   installed $q/left-pad: $(head -c 24 "$d/$q/left-pad/index.js" | head -1)"; fi; done; [ $any = 0 ] && echo "   installed left-pad: none"; }
state() { (cd "$d" && echo "   changed: $(git status --short | tr '\n' ';' | cut -c1-300)"
  for f in package-lock.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb package.json pnpm-workspace.yaml .yarnrc.yml packages/a/package.json packages/b/package.json; do [ -f $f ] && n=$(grep -a -c '\.socket/vendor' $f) && [ "$n" != 0 ] && echo "   $f: $n line(s) name .socket/vendor"; done
  echo "   artifact: $(ls .socket/vendor/npm/*/*.tgz 2>/dev/null | wc -l); ledger entries: $(grep -c '"uuid"' .socket/vendor/state.json 2>/dev/null || echo none); manifest patches: $(grep -c '"uuid"' .socket/manifest.json 2>/dev/null || echo none)"); }
for row in $rows; do
  d=$(mktemp -d $W/$T-$row.XXXX); cp -a "$base/." "$d/"; rm -rf "$d/node_modules"
  echo; echo "===== [$T] $row"
  case $row in
    check) run vendor --check; frozen;;
    scan) run scan --yes; state; run vendor --check; frozen;;
    listvex) frozen; run list; run vex --product pkg:generic/app@1.0.0 -O "$d/vex.json"; grep -o '"status": *"[a-z_]*"' "$d/vex.json" 2>/dev/null | head -3;;
    rollback) run rollback --yes; state; frozen; run rollback --yes;;
    revert) run vendor --revert; state; frozen;;
    remove) run remove pkg:npm/left-pad@1.3.0 --yes; state; frozen;;
    repair) run repair; state; run vendor --check; frozen;;
    apply) frozen; run apply --offline; run apply --check --offline;;
    scan-rollback) run scan --yes; run rollback --yes; state; frozen;;
    scan-revert) run scan --yes; run vendor --revert; state; frozen;;
    scan-remove) run scan --yes; run remove pkg:npm/left-pad@1.3.0 --yes; state; frozen;;
    newer) echo "-- scan --yes (a newer patch on offer)"; sp $PORT2 scan --yes; state; echo "-- vendor --check"; sp $PORT2 vendor --check; frozen; echo "-- rollback --yes"; sp $PORT2 rollback --yes; state; frozen;;
    vendor) run vendor; state; run vendor --check; frozen;;
  esac
done
