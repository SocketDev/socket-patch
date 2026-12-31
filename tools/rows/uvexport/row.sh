#!/bin/bash
# usage: row.sh <socket-patch binary> <work dir>     env: PORT (18941), TOOLS, EXPORT (the flags the project exports with)
# The `uv export --frozen -o requirements.txt` remedy of `pypi_multiple_lockfiles`, run as printed in a uv project
# whose requirements.txt was exported with other flags. The state the remedy is printed in: uv.lock wired to the
# vendored wheel, requirements.txt back on the registry pin, the ledger without the entry (a merge that kept the
# other side of both).
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); PORT=${PORT:-18941}; HERE=$(cd "$(dirname "$0")" && pwd); TOOLS=${TOOLS:-$HERE/..}
EXPORT=${EXPORT:---no-hashes --no-dev --no-emit-project}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
env_() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])}))
for ev in e.get('events',[]):
    if ev.get('errorCode')=='pypi_multiple_lockfiles': print('      ', (ev.get('reason') or ev.get('error') or '')[:420])
for w in (e.get('warnings') or []):
    if w.get('code')=='pypi_multiple_lockfiles': print('      ', w.get('detail','')[:420])" $1; }
sp() { local out=$W/$1.json; shift; $BIN "$@" --json $API > $out 2> $out.err; echo "    socket-patch $*: exit $? $(env_ $out)"; }
cd $W; WHEEL=six-1.16.0-py2.py3-none-any.whl
[ -f $WHEEL ] || curl -sSLO "$(curl -s https://pypi.org/pypi/six/1.16.0/json | python3 -c "import json,sys;print([f['url'] for f in json.load(sys.stdin)['urls'] if f['filename'].endswith('.whl')][0])")"
rm -rf proj; mkdir proj; cd proj
printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[dependency-groups]\ndev = ["iniconfig==2.0.0"]\n' > pyproject.toml
uv lock -q; uv export -q --frozen $EXPORT -o requirements.txt; echo "== uv $(uv --version | cut -d' ' -f2); the project exports with: uv export --frozen $EXPORT -o requirements.txt"
echo " requirements.txt before the scan:"; grep -v '^#' requirements.txt | sed 's/^/    | /' | cut -c1-150
git init -q .; printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base
python3 $TOOLS/pypi/pyapi.py $PORT $W/api.log $W/$WHEEL six 1.16.0 six.py > $W/api.out 2>&1 & APID=$!; sleep 1.5
echo " vendored scan:"; sp s1 scan --mode vendored --yes; echo "    changed: [$(git status --short | grep -v ' \.socket/' | tr '\n' ' ')]"; grep -v '^#' requirements.txt | sed 's/^/    | /' | cut -c1-170
$G add -A; $G commit -qm vendored
[ -n "$SYNC" ] && { uv sync -q --locked; echo " uv sync --locked: exit $?; six.py last line: $(tail -1 .venv/lib/python*/site-packages/six.py | cut -c1-40)"; }
echo " the state the remedy is printed in: requirements.txt from before the scan, the ledger without its entry"
git checkout -q HEAD~1 -- requirements.txt; python3 - <<'PY'
import json
p='.socket/vendor/state.json'; s=json.load(open(p)); s['entries']={}; json.dump(s,open(p,'w'),indent=2)
PY
sp s2 scan --mode vendored --yes
echo " the remedy as printed: uv export --frozen -o requirements.txt"; uv export -q --frozen -o requirements.txt; echo "    exit $?"; grep -v '^#' requirements.txt | sed 's/^/    | /' | cut -c1-170
sp s3 scan --mode vendored --yes; sp c3 vendor --check
uv venv -q $W/venv; uv pip install -q --python $W/venv/bin/python -r requirements.txt > $W/pip.log 2>&1; echo "    uv pip install -r requirements.txt: exit $?; six.py last line: $(tail -1 $W/venv/lib/python*/site-packages/six.py | cut -c1-60); installed: $(uv pip list -q --python $W/venv/bin/python 2>/dev/null | tail -n +3 | awk '{print $1"=="$2}' | tr '\n' ' ')"
kill $APID 2>/dev/null; wait $APID 2>/dev/null; exit 0
