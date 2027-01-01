# rows.sh: source it, then build rows by hand against one running stand-in.
#   python3 ../hapi.py 18600 <log> left-pad@1.3.0 &     (stop it by pid)
#   ROWS=<work-dir> BIN=<cli> PNPMS=<dir holding p<major>/node_modules/.bin/pnpm> . rows.sh
#   usepnpm 12; mk $ROWS/r1 'gitBranchLockfile: yes\n'; cp pnpm-lock.feature.yaml pnpm-lock.yaml; commit locked
#   sp $ROWS/r1 scan --mode hosted --yes --json 2>/dev/null | summ; changed; commit patched; fresh $ROWS/r1
PORT=${PORT:-18600}
export CI=1; unset NPM_CONFIG_USERCONFIG
usepnpm() { mkdir -p "$ROWS/shim$1"; printf '#!/bin/sh\nexec "%s" "$@"\n' "$PNPMS/p$1/node_modules/.bin/pnpm" > "$ROWS/shim$1/pnpm"; chmod +x "$ROWS/shim$1/pnpm"; export PATH="$ROWS/shim$1:$PATH"; }
sp() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o NO_PROXY=127.0.0.1,localhost "$BIN" "$@" --cwd "$d"; }
summ() { python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print("  status", d.get("status"), {k:v for k,v in (d.get("summary") or {}).items() if v}, "error:", json.dumps(d.get("error"))[:600] if d.get("error") else None); [print("   warning", w.get("code"), "|", (w.get("detail") or w.get("message") or "")[:int(__import__("os").environ.get("WMAX","400"))]) for w in d.get("warnings",[])]; [print("   event", e.get("action"), e.get("purl"), e.get("errorCode"), (e.get("error") or e.get("reason") or "")[:300]) for e in d.get("events",[])]
except Exception as e: print("  unparsed", e)'; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
# mk <dir> <setting lines, printf %b>: the root and packages/a (left-pad 1.3.0) on a branch named
# feature, installed by the pnpm on PATH; the manifests are committed, the locks are not yet.
mk() { rm -rf "$1"; mkdir -p "$1/packages/a" && cd "$1" && git init -q -b feature . && printf 'packages:\n  - "packages/*"\n%b' "$2" > pnpm-workspace.yaml && echo '{"name":"root","version":"1.0.0","private":true}' > package.json && echo '{"name":"a","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > packages/a/package.json && printf 'node_modules/\n' > .gitignore && G add -A && G commit -qm manifests; pnpm install > "../$(basename "$1").inst.log" 2>&1; echo "pnpm $(pnpm --version) install exit=$?; locks: $(find . -name 'pnpm-lock*.yaml' -not -path '*/node_modules/*' | sort | tr '\n' ' ')"; }
commit() { G add -A >/dev/null 2>&1; G commit -qm "$1" >/dev/null 2>&1; }
changed() { echo "   files changed: $(git status --porcelain | awk '{print $2}' | tr '\n' ' ')"; }
held() { local f="$1/packages/a/node_modules/left-pad/index.js"; if [ ! -e "$f" ]; then echo "   packages/a resolves no left-pad"; elif grep -q 'socket-patched' "$f"; then echo "   packages/a resolves the PATCHED left-pad"; else echo "   packages/a resolves the UPSTREAM left-pad"; fi; }
fresh() { rm -rf "$1.fresh"; git clone -q "$1" "$1.fresh" && (cd "$1.fresh" && pnpm install --frozen-lockfile > "$1.ci.log" 2>&1; echo "== fresh clone: pnpm install --frozen-lockfile exit=$?"; grep -m2 -E 'ERR_PNPM|╰─▶|Error' "$1.ci.log" | cut -c1-220 | sed 's/^/     /'); held "$1.fresh"; }
