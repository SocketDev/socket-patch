#!/bin/bash
# rows.sh <work-dir> <cli> <vendored|hosted|agent> [rollback|remove|revert]: one pnpm package whose
# lock is written by the pnpm on PATH under the settings given. The scan in <mode>, what a plain
# `pnpm install` then makes of the lock the scan wrote (does it rewrite it?) and of the installed
# copy, `vex`, `vendor --check`, `apply --check`, a frozen install in a fresh clone, the undo, the
# tree against the first commit, and a frozen install of the undone tree.
# PKG=<name@version>  the patched release (default left-pad@1.3.0)
# TOP=<name@version>  the one dependency package.json declares (default: PKG), for a patched
#                     release that is transitive (PKG=is-number@6.0.0 TOP=is-odd@3.0.1)
# PNPMWS=<text>       appended to pnpm-workspace.yaml before the install (pnpm 10 and later)
# NPMRC=<text>        written to .npmrc before the install (pnpm 9 and older)
# WMAX=<n>            characters of each warning's detail to print (default 500)
# Against ../hapi.py (HAPI=<path>). PORT (default 8711). The script refuses a work directory that
# exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=${3:-vendored}; UNDO=${4:-rollback}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8711}; HAPI=${HAPI:-$HERE/../hapi.py}
PKG=${PKG:-left-pad@1.3.0}; PN=${PKG%@*}; PV=${PKG##*@}; TOP=${TOP:-$PKG}
cd "$W"
python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 &
PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 3
sp() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok' | sed "s|$W|<W>|g" | cut -c1-700; return ${PIPESTATUS[0]}; }
spj() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>/dev/null; }
summ() { sed "s|$W|<W>|g" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print("  status", d.get("status"), {k:v for k,v in (d.get("summary") or {}).items() if v}); [print("   warning", w.get("code"), "|", (w.get("detail") or w.get("message") or "")[:int(__import__("os").environ.get("WMAX","500"))]) for w in d.get("warnings",[])]; [print("   event", e.get("action"), e.get("purl"), e.get("errorCode"), (e.get("error") or e.get("reason") or "")[:300]) for e in d.get("events",[])]
except Exception as e: print("  unparsed", e)'; }
held() { echo "   installed $PN holds patched bytes: $(find node_modules -path "*node_modules/$PN/index.js" 2>/dev/null | xargs -r grep -l 'socket-patched' 2>/dev/null | wc -l) of $(find node_modules -path "*node_modules/$PN/index.js" 2>/dev/null | wc -l) index.js"; }
entry() { echo "   lock lines naming $PN, a tarball or a time:"; grep -n "$PN\|tarball\|^time:\|^  [^ ].*: '20" pnpm-lock.yaml | cut -c1-260 | sed 's/^/     /'; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir -p proj && cd proj && git init -q .
printf '{"name":"root","version":"1.0.0","private":true,"dependencies":{"%s":"%s"}}\n' "${TOP%@*}" "${TOP##*@}" > package.json
[ -n "${PNPMWS:-}" ] && printf '%b' "$PNPMWS" >> pnpm-workspace.yaml
[ -n "${NPMRC:-}" ] && printf '%b' "$NPMRC" >> .npmrc
CI=1 pnpm install --silent >"$W/inst.log" 2>&1; echo "install: exit=$? ($(pnpm --version), lock $(grep -m1 -o "lockfileVersion.*" pnpm-lock.yaml | tr -d "\"',:" | cut -d' ' -f2))"
printf 'node_modules/\n' > .gitignore; G add -A >/dev/null 2>&1; G commit -qm init
entry
if [ "$MODE" = agent ]; then echo "== scan --mode agent --yes --json"; spj "$W/proj" scan --mode agent --yes --json | summ
else echo "== scan --mode $MODE --yes --json"; spj "$W/proj" scan --mode $MODE --yes --json | summ; fi
entry
G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
CI=1 pnpm install --silent >"$W/inst2.log" 2>&1; echo "== pnpm install after the scan: exit=$?; files it changed: $(git status --porcelain | tr '\n' ' ')"
git diff | grep '^[-+]' | grep -v '^+++\|^---' | cut -c1-220 | sed 's/^/     /' | head -20
git checkout -q -- . 2>/dev/null
held
for c in "vex --product pkg:npm/root@1.0.0" "vendor --check" "apply --check"; do echo "== $c"; out=$(sp "$W/proj" $c); code=$?; printf '%s\n' "$out" | grep -v '^\s*$' | grep -i '"status"\|justification\|warn\|error\|not \|copy\|verified\|unpatched\|attest\|withh\|omit' | head -${LINES_MAX:-10}; echo "exit=$code"; done
cd "$W" && git clone -q proj fresh && cd fresh && CI=1 pnpm install --frozen-lockfile --silent >"$W/ci.log" 2>&1; echo "== fresh clone: frozen install exit=$?"; tail -3 "$W/ci.log" | cut -c1-300 | sed 's/^/     /'
held
cd "$W/proj"
case $UNDO in
  rollback) echo "== rollback --yes --json"; spj "$W/proj" rollback --yes --json | summ ;;
  remove) echo "== remove pkg:npm/$PKG --yes --json"; spj "$W/proj" remove pkg:npm/$PKG --yes --json | summ ;;
  revert) echo "== vendor --revert --json"; spj "$W/proj" vendor --revert --json | summ ;;
esac
entry
echo "== the undone tree against the first commit: $(git diff --stat $(git rev-list --max-parents=0 HEAD) -- . ':!.socket' | tail -1)"; git diff $(git rev-list --max-parents=0 HEAD) -- . ':!.socket' | grep '^[-+]' | grep -v '^+++\|^---' | cut -c1-220 | sed 's/^/     /' | head -20
echo "   left under .socket: $(find .socket -type f 2>/dev/null | head -5 | tr '\n' ' ')"
rm -rf node_modules; CI=1 pnpm install --frozen-lockfile --silent >"$W/ci2.log" 2>&1; echo "== frozen install of the undone tree: exit=$?"; tail -3 "$W/ci2.log" | cut -c1-300 | sed 's/^/     /'
held
