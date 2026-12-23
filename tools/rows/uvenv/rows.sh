#!/bin/bash
# rows.sh <work-dir> <cli> <port> <hosted|vendored> <label> [NAME=value ...]: a uv setting given
# in the environment, where #564 and #1603 read the same setting from pyproject.toml and uv.toml.
# The project `p` (dependencies = ["six==1.16.0"], a uv.lock, a synced .venv), patched by
# ../pypi/pyapi.py on <port>. The scan and every uv command after it run with the NAME=value pairs
# exported; a pair spelled FILE:<line> is written into the project's uv.toml instead (the control
# the two fixes cover). Each row takes a new directory under <work-dir> and deletes nothing.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; LABEL=$5; shift 5
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/$MODE-$LABEL-$(date +%s%N); mkdir -p $P; cd $P
export UV_CACHE_DIR=$P.cache
printf '.venv\n' > .gitignore
printf '[project]\nname = "p"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' > pyproject.toml
uv lock -q; uv sync -q --locked
ENVS=""
for pair in "$@"; do
  case $pair in
    FILE:*) printf '%s\n' "${pair#FILE:}" >> uv.toml;;
    *) export "$pair"; ENVS="$ENVS $pair";;
  esac
done
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
six() { tail -1 .venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-60; }
echo "== uv $(uv --version | cut -d' ' -f2), $MODE, $LABEL:${ENVS:- (no variable)}$( [ -f uv.toml ] && echo " uv.toml: $(tr '\n' ';' < uv.toml)")"
$SP scan --mode $MODE --yes --json $API > $P.scan.json 2> $P.scan.err; echo "  scan --mode $MODE: exit $?"
python3 - $P.scan.json <<'EOF' | sed 's/^/  | /' | cut -c1-600
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("not JSON:", e); sys.exit()
def walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ("status", "applied", "skipped", "failed", "errorCode", "code", "reason") and not isinstance(v, (dict, list)):
                print(f"{path}{k}: {v}")
            elif k in ("warnings",) and isinstance(v, list):
                for w in v:
                    print(f"{path}warning: {w.get('code') if isinstance(w, dict) else w}: {(w.get('message') or w.get('detail') or '')[:330] if isinstance(w, dict) else ''}")
            else:
                walk(v, path + k + ".")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path)
walk(d)
EOF
echo "  git status: $(git status --short | tr '\n' ';')"
echo "  the source the scan wrote: $(grep -A2 'tool.uv.sources' pyproject.toml | tail -n +2 | tr '\n' ' ' | cut -c1-200)"
o=$(uv lock --check 2>&1); echo "  uv lock --check: exit $? $(echo "$o" | grep -i -m1 'error\|needs' | cut -c1-220)"
o=$(uv sync --locked 2>&1); echo "  uv sync --locked: exit $? [six: $(six)] $(echo "$o" | grep -i -m2 'error\|needs\|conflict\|no-binary' | tr '\n' ' ' | cut -c1-320)"
o=$(uv sync --frozen 2>&1); echo "  uv sync --frozen: exit $? [six: $(six)] $(echo "$o" | grep -i -m2 'error\|needs\|conflict\|no-binary' | tr '\n' ' ' | cut -c1-320)"
cp uv.lock $P.lock-after-scan
o=$(uv sync 2>&1); echo "  uv sync: exit $? [six: $(six)] $(echo "$o" | grep -i -m2 'error\|needs\|conflict\|no-binary' | tr '\n' ' ' | cut -c1-320)"
echo "  uv.lock after the plain sync: $(cmp -s uv.lock $P.lock-after-scan && echo 'as the scan left it' || echo "rewritten by uv: six from $(grep -A3 '^name = "six"' uv.lock | grep '^source' | cut -c1-120)")"
o=$(uv run --quiet python -c 'import six; print(open(six.__file__).read().splitlines()[-1][:60])' 2>&1); echo "  uv run: exit $? [$(echo "$o" | tail -1 | cut -c1-200)]"
o=$($SP vex --output $P.vex.json $API 2>&1); c=$?; echo "  vex: exit $c $(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception as e:
    print("no document"); sys.exit()
print("statements:", [(s.get("status"), [p.get("@id") for p in s.get("products", [])][:1]) for s in d.get("statements", [])])' $P.vex.json 2>&1 | cut -c1-260) $(echo "$o" | grep -i -m2 'omit\|warn\|error' | tr '\n' ' ' | cut -c1-300)"
echo "  dir: $P"
