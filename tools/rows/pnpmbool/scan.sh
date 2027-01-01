#!/usr/bin/env bash
# scan.sh <work-dir> <cli> <pnpm-binary> <port> <mode> <setting> <spelling> [undo]
# A two-project pnpm workspace (root, packages/a with left-pad 1.3.0) whose
# pnpm-workspace.yaml spells one boolean setting as given. The real pnpm
# installs and locks it; then the scan in <mode> from the root, the files it
# changed, a frozen install in a fresh clone and which copy that installs,
# vex, and (with a 8th argument) the undo and a frozen install after it.
# Against ../hapi.py (HAPI=<path>), started here and stopped by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PNPM=$3; PORT=$4; MODE=$5; SETTING=$6; SP=$7; UNDO=${8:-}
HERE=$(cd "$(dirname "$0")" && pwd); HAPI=${HAPI:-$HERE/../hapi.py}
mkdir -p "$W/shim"; printf '#!/bin/sh\nexec "%s" "$@"\n' "$PNPM" > "$W/shim/pnpm"; chmod +x "$W/shim/pnpm"
export PATH="$W/shim:$PATH" CI=1; unset NPM_CONFIG_USERCONFIG
python3 "$HAPI" "$PORT" "$W/api.log" left-pad@1.3.0 > "$W/api.out" 2>&1 &
PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 3
spj() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o NO_PROXY=127.0.0.1,localhost "$BIN" "$@" --cwd "$d" 2>"$W/err.log"; echo "exit=$?" >&2; }
summ() { sed "s|$W|<W>|g" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print("  status", d.get("status"), {k:v for k,v in (d.get("summary") or {}).items() if v}); [print("   warning", w.get("code"), "|", (w.get("detail") or w.get("message") or "")[:int(__import__("os").environ.get("WMAX","330"))]) for w in d.get("warnings",[])]; [print("   event", e.get("action"), e.get("purl"), e.get("errorCode"), (e.get("error") or e.get("reason") or "")[:300]) for e in d.get("events",[])]
except Exception as e: print("  unparsed", e)'; }
held() { local f="$1/packages/a/node_modules/left-pad/index.js"; if [ ! -e "$f" ]; then echo "   packages/a resolves no left-pad"; elif grep -q 'socket-patched' "$f"; then echo "   packages/a resolves the PATCHED left-pad"; else echo "   packages/a resolves the UPSTREAM left-pad"; fi; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir -p "$W/proj/packages/a" && cd "$W/proj" && git init -q -b feature .
printf 'packages:\n  - "packages/*"\n%s: %s\n' "$SETTING" "$SP" > pnpm-workspace.yaml
echo '{"name":"root","version":"1.0.0","private":true}' > package.json
echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json
printf 'node_modules/\n' > .gitignore; G add -A; G commit -qm manifests
pnpm install >"$W/inst.log" 2>&1; echo "pnpm $(pnpm --version), \`$SETTING: $SP\`: install exit=$?; locks: $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')"
if [ -n "${STALE:-}" ]; then b=$(ls pnpm-lock.*.yaml 2>/dev/null | head -1); [ -n "$b" ] && [ ! -e pnpm-lock.yaml ] && cp "$b" pnpm-lock.yaml; [ -e pnpm-lock.yaml ] || { pnpm install --lockfile-only --config.lockfile=true >/dev/null 2>&1; }; echo "   (STALE: locks now: $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' '))"; fi
G add -A >/dev/null 2>&1; G commit -qm locked
echo "== scan --mode $MODE --yes --json (from the root)"; spj "$W/proj" scan --mode "$MODE" --yes --json | summ
echo "   files changed: $(git status --porcelain | awk '{print $2}' | tr '\n' ' ')"
if [ -n "${REMEDY:-}" ]; then echo "== the remedy: scan --mode $MODE --yes --json in $REMEDY"; spj "$W/proj/$REMEDY" scan --mode "$MODE" --yes --json | summ; echo "   files changed: $(git status --porcelain | awk '{print $2}' | tr '\n' ' ')"; fi
grep -rn 'left-pad' $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*') | grep -i 'tarball\|127.0.0.1\|socket\|file:' | cut -c1-200 | sed 's/^/     /' | head -6
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
cd "$W" && git clone -q proj fresh && cd fresh && pnpm install --frozen-lockfile >"$W/ci.log" 2>&1; echo "== fresh clone: pnpm install --frozen-lockfile exit=$?"; grep -m2 -E 'ERR_PNPM|Error' "$W/ci.log" | cut -c1-260 | sed 's/^/     /'
held "$W/fresh"
echo "== vex --json in the clone"; spj "$W/fresh" vex --product pkg:npm/root@1.0.0 --json > "$W/vex.json"; python3 - "$W/vex.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1]))
    st=d.get("statements") or (d.get("document") or {}).get("statements") or []
    print("   statements:", [(s.get("status"), s.get("justification")) for s in st] or "none", "| status", d.get("status"), "|", [w.get("code") for w in d.get("warnings",[])], json.dumps(d.get("error"))[:300])
except Exception as e: print("   unparsed", e, open(sys.argv[1]).read()[:300])
PY
if [ -n "$UNDO" ]; then
  cd "$W/proj"; echo "== $UNDO --yes --json"; spj "$W/proj" $UNDO --yes --json | summ
  echo "   against the locked commit: $(git diff --stat HEAD~1 -- . ':!.socket' | tail -1)"
  rm -rf node_modules packages/a/node_modules; pnpm install --frozen-lockfile >"$W/ci2.log" 2>&1; echo "== frozen install of the undone tree: exit=$?"; held "$W/proj"
fi
