#!/bin/bash
# usage: [UVV=0.14.0] rows.sh <new work dir> <cli> <patch api port> <osv port> <hosted|vendored|control>
# `uv audit` over a lock the scan pinned. The sandbox cannot reach api.osv.dev, so the audit is given
# `--service-url http://127.0.0.1:<osv port>`: `osv.py <osv port> <log> idna==3.6` (one made-up advisory
# for idna 3.6, none for six; every query logged). `../pypi/pyapi.py <port> <log> <idna 3.6 wheel> idna
# 3.6 idna/core.py` running (its patch claims another advisory, so OSV-TEST-IDNA is one the patch does
# not fix). A uv project with idna 3.6 and six 1.16.0; the audit in a fresh clone before the scan, after
# it and after the undo: its exit, its summary, and what it asked the service.
#   control   no scan: the user's own URL source for the untouched idna wheel, locked by uv
# UVV picks the uv release (`uvx uv@<release>`); default: the uv on PATH.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; OSV=$4; MODE=$5
export NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
if [ -n "${UVV:-}" ]; then uvv() { uvx -q uv@$UVV "$@"; }; else uvv() { uv "$@"; }; fi
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
OSVLOG=${OSVLOG:-$(dirname "$W")/osv-$OSV.log}; [ -f "$OSVLOG" ] || { echo "no OSV log at $OSVLOG (start osv.py with that path, or set OSVLOG)"; exit 2; }
d=$W/proj; mkdir -p "$d"; cd "$d"; git init -q .
if [ "$MODE" = control ]; then
  printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna @ https://files.pythonhosted.org/packages/c2/e7/a82b05cf63a603df6e68d59ae6a68bf5064484a0718ea5033660af4b54a9/idna-3.6-py3-none-any.whl", "six==1.16.0"]\n' > pyproject.toml
else
  printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6", "six==1.16.0"]\n' > pyproject.toml
fi
uvv lock -q > "$W/make.log" 2>&1 && uvv sync -q >> "$W/make.log" 2>&1 || { echo "uv lock failed: $(tail -2 "$W/make.log")"; exit 1; }
printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base
gate() { # gate <label>
  local c="$W/clone-$1"; git clone -q "$d" "$c"; ( cd "$c"
    uvv sync -q --locked > "$W/sync-$1.log" 2>&1; s=$?
    inst=$(tail -1 .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream)
    for how in --locked --frozen; do
      mark=$(wc -l < "$OSVLOG" 2>/dev/null || echo 0)
      uvv audit $how --service-url http://127.0.0.1:$OSV > "$W/audit-$1$how.log" 2>&1 < /dev/null; a=$?
      asked=$(tail -n +$((mark+1)) "$OSVLOG" 2>/dev/null | python3 -c "
import json,sys
q=[]
for l in sys.stdin:
    b=json.loads(l).get('body') or {}
    q += ['%s %s' % (x.get('package',{}).get('name'), x.get('version')) for x in b.get('queries',[])]
print(', '.join(q) or 'nothing')")
      echo "  [$1] sync --locked exit $s (idna $inst); uv audit $how: exit $a; $(grep -v 'UV_NATIVE_TLS\|experimental' "$W/audit-$1$how.log" | grep -i -E 'Found|error|No known|has [0-9]+ known|warning' | head -3 | tr '\n' ' ' | tr -s ' ' | cut -c1-200)| asked: $asked"
    done ); }
echo "== uv $(uvv --version | cut -d' ' -f2), $MODE"
gate before
if [ "$MODE" != control ]; then
  sp scan --mode $MODE --yes $API > "$W/scan.out" 2> "$W/scan.err"; echo "  scan --mode $MODE: exit $?; $(grep -E 'Switched|Vendored' "$W/scan.out" | head -1 | cut -c1-120); uv.lock idna: $(grep -A2 '^name = "idna"' uv.lock | tail -2 | tr '\n' ' ' | sed 's|[0-9a-f]\{40,\}|<hex>|g; s|http://127.0.0.1:[0-9]*/patch/pypi/[^"]*/|PATCH/|' | cut -c1-200)"
  $G add -A; $G commit -qm pinned
  gate after
  if [ $MODE = vendored ]; then sp vendor --revert --yes $API > "$W/undo.out" 2>&1; else sp rollback --yes $API > "$W/undo.out" 2>&1; fi; echo "  the undo: exit $?"
  $G add -A; $G commit -qm undone --allow-empty
  gate undone
fi
