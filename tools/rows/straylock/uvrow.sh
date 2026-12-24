#!/bin/bash
# usage: uvrow.sh <work> <cli> <port> <hosted|vendored> <stray|control>
# The uv twin of row.sh: a uv workspace whose member keeps a uv.lock of
# its own (locked alone before it joined the workspace), in a git
# checkout. A bare scan from the workspace root, uv's locked sync, a
# second scan, the scan with the member's lock moved away.
# Needs ../pyapi.py on <port> serving six 1.16.0. Deletes nothing.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; KIND=$5
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1; unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
D=$(mktemp -d "$W/uv-$MODE-$KIND.XXXXXX"); export UV_CACHE_DIR=$D/cache; echo "== uv $(uv --version | cut -d' ' -f2) $MODE $KIND: $D"
mkdir -p $D/alone $D/repo/packages/a
printf '[project]\nname = "a"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' > $D/alone/pyproject.toml
(cd $D/alone && uv lock -q)
cd $D/repo
printf '[project]\nname = "root"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[tool.uv.workspace]\nmembers = ["packages/*"]\n' > pyproject.toml
cp $D/alone/pyproject.toml packages/a/pyproject.toml
uv lock -q; uv sync -q --locked --all-packages
[ "$KIND" = stray ] && cp $D/alone/uv.lock packages/a/uv.lock
printf '.venv\ncache\n' > .gitignore
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm base
six() { tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream; }
scan() { out=$($SP scan --mode $MODE --yes $API 2>&1); rc=$?; echo "  $1: exit=$rc"; printf '%s\n' "$out" | grep -E '^(== |Error|Patched|\s*\[error\])' | cut -c1-460 | sed 's/^/      /'; }
scan "bare scan --mode $MODE --yes from the root"
echo "  changed: [$(git status --porcelain | sed 's/^...//' | tr '\n' ' ')]"
out=$($SP scan --mode $MODE --yes --json $API 2>/dev/null); rc=$?
printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin)
print("  the same with --json: exit=%s status=%s summary=%s warnings=%s" % (sys.argv[1], d.get("status"), {k:v for k,v in (d.get("summary") or {}).items() if v}, [x.get("code") for x in d.get("warnings",[])]))' "$rc"
o=$(uv lock --check 2>&1); echo "  uv lock --check at the root: exit=$?"
o=$(uv sync --locked --all-packages 2>&1); echo "  uv sync --locked at the root: exit=$?; six is $(six)"
o=$(cd packages/a && uv sync --locked 2>&1); echo "  uv sync --locked inside the member: exit=$?; six is $(six); the member's own .venv: $([ -d packages/a/.venv ] && echo yes || echo none)"
o=$($SP vex --product pkg:generic/app $API 2>&1); echo "  vex at the root: exit=$?, $(printf '%s' "$o" | grep -c '"not_affected"') not_affected line(s)"
scan "a second bare scan"
if [ "$KIND" = stray ]; then
  out=$($SP scan --mode $MODE --yes --cwd packages/a $API 2>&1); echo "  scan --cwd packages/a: exit=$?"; printf '%s\n' "$out" | grep -E '^(Error|\s*\[error\])' | cut -c1-460 | sed 's/^/      /'
  mkdir -p $D/moved; mv packages/a/uv.lock $D/moved/uv.lock
  scan "the bare scan with the member's lock moved away"
fi
