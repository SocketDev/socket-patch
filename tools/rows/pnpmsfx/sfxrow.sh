#!/bin/bash
# An agent patch of a package pnpm builds, then a build of that package, then
# what pnpm's store hands the next install: in a second project that never ran
# socket-patch, and in the first one after `rollback` and a clean reinstall.
# usage: sfxrow.sh <work dir> <socket-patch binary> <rebuild|approve> [pnpm version]
#   rebuild: the build is approved from the start; `pnpm rebuild` runs after `apply`.
#   approve: the first install leaves the build unapproved (pnpm 10 and later);
#            `onlyBuiltDependencies` is added after `apply` and `pnpm install` runs it.
# The store is <work dir>/store (`--store-dir`), never the machine's default one.
# APPROVE=none writes no approval (pnpm 9 and earlier build every package);
# APPROVE=allow writes `allowBuilds:` (pnpm 10.34 and later).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HOW=$3; VER=${4:-}; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1; unset CI
if [ -n "$VER" ]; then P="npx -y pnpm@$VER"; else P=pnpm; fi
q() { grep -v 'Update\|Changelog\|pnpm add -g\|│\|╭\|╰\|^$\|npm warn'; }
last() { tail -c 40 "$1/node_modules/bufferutil/index.js" | tr '\n' ' '; }
rm -rf "$W/a" "$W/b" "$W/store"; mkdir -p "$W/a" "$W/b"
for p in a b; do (cd "$W/$p" && git init -q . && printf '{"name":"proj-%s","version":"1.0.0","private":true,"dependencies":{"bufferutil":"4.0.8"}}\n' $p > package.json); done
approve() { case "${APPROVE:-only}" in
    none) : ;;
    allow) printf 'allowBuilds:\n  bufferutil: true\n' > "$1/pnpm-workspace.yaml" ;;
    *) printf 'onlyBuiltDependencies:\n  - bufferutil\n' > "$1/pnpm-workspace.yaml" ;; esac; }
echo "pnpm $($P --version 2>/dev/null | tail -1), $HOW"
cd "$W/a"; [ "$HOW" = rebuild ] && approve "$W/a"
$P install --store-dir "$W/store" 2>&1 | q | grep -c 'install: Done' | sed 's/^/A: install, builds run: /'
python3 "$HERE/../stage.py" . 'a0000005-1111-4111-8111-000000000005=pkg:npm/bufferutil@4.0.8=package/index.js=node_modules/bufferutil/index.js=\n/* socket-patched */\n' > /dev/null
"$BIN" apply --offline > "$W/apply.out" 2>&1; echo "A: apply exit $?: $(grep -m1 'Note:\|Error' "$W/apply.out")"
if [ "$HOW" = rebuild ]; then $P rebuild --store-dir "$W/store" 2>&1 | q | grep -c 'install: Done' | sed 's/^/A: pnpm rebuild, builds run: /'
else approve "$W/a"; $P install --store-dir "$W/store" 2>&1 | q | grep -c 'install: Done' | sed 's/^/A: build approved, pnpm install, builds run: /'; fi
python3 - "$W/store" <<'PY'
import glob, json, sys
for f in glob.glob(sys.argv[1] + "/**/*bufferutil@4.0.8.json", recursive=True):
    d = json.load(open(f)); print("store: side effects of bufferutil@4.0.8:", json.dumps({k.split(";deps")[0]: {a: sorted(b) if isinstance(b, dict) else b for a, b in v.items()} for k, v in (d.get("sideEffects") or {}).items()}))
PY
cd "$W/b"; approve "$W/b"; $P install --store-dir "$W/store" 2>&1 | q | tail -1 | sed 's/^/B: /'; echo "B (no .socket, never ran socket-patch): index.js ends: $(last "$W/b")"
cd "$W/a"; "$BIN" rollback --offline --yes > "$W/rollback.out" 2>&1; echo "A: rollback exit $?; index.js ends: $(last "$W/a")"
rm -rf node_modules; $P install --store-dir "$W/store" --frozen-lockfile 2>&1 | q | tail -1 | sed 's/^/A: clean reinstall: /'; echo "A: index.js ends: $(last "$W/a"); list: $("$BIN" list 2>&1 | tail -1)"
