#!/bin/bash
# py.sh <new-work-dir> <cli> <rq|uv|poetry> <vendored|hosted>: the documented `trivy fs --vex
# socket.vex.json --show-suppressed .` over a Python project. idna 3.6 in a requirements.txt (rq),
# a uv project (uv) or a Poetry project (poetry: `uvx poetry`), installed by the real tool; Trivy
# before; the scan in <mode> against ../pypi/pyapi.py, whose record claims idna's GHSA-jjg7-2v4v-x38h
# (CVE-2024-3651; PYAPI_VULNS); a reinstall into a fresh environment; Trivy again; `socket-patch vex
# --output socket.vex.json`; Trivy with the document. TRIVY, TRIVY_CACHE as tv.sh.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; FX=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/lib.sh"
PORT=${PORT:-8767}; PYAPI=${PYAPI:-$HERE/../pypi/pyapi.py}
WHEEL=idna-3.6-py3-none-any.whl
export PYAPI_VULNS=${PYAPI_VULNS:-'{"GHSA-jjg7-2v4v-x38h":{"cves":["CVE-2024-3651"],"summary":"s","severity":"medium","description":"d"}}'}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 POETRY_VIRTUALENVS_IN_PROJECT=true
cd "$W"
curl -sSO https://files.pythonhosted.org/packages/c2/e7/a82b05cf63a603df6e68d59ae6a68bf5064484a0718ea5033660af4b54a9/$WHEEL || exit 1
python3 "$PYAPI" $PORT "$W/api.log" "$W/$WHEEL" idna 3.6 idna/core.py > "$W/api.out" 2>&1 & API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 2
SPENV="SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o"
sp() { env $SPENV "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-700:].replace('\n','\n    stdout: '))
    sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:260]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:300]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -5 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
mark() { tail -1 "$W"/proj/.venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q -i 'socket\|patch' && echo PATCHED || echo upstream; }
mkdir proj && cd proj && git init -q .
case $FX in
  rq) printf 'idna==3.6\n' > requirements.txt; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt;;
  uv) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6"]\n' > pyproject.toml; uv lock -q; uv sync -q;;
  poetry) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6"]\n\n[tool.poetry]\npackage-mode = false\n' > pyproject.toml; uvx -q poetry lock -q > "$W/poetry.log" 2>&1; uvx -q poetry install -q >> "$W/poetry.log" 2>&1;;
esac
printf '.venv/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $FX, idna 3.6, $MODE; installed copy: $(mark)"
"$TV" before "$W/proj"
sp scan --mode $MODE --yes --json
rm -rf .venv
case $FX in
  rq) uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt; echo "  fresh environment, uv pip install -r requirements.txt: exit $?; installed copy: $(mark)"; echo "  requirements.txt: $(tr '\n' '|' < requirements.txt | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-400)";;
  uv) uv sync -q --locked; echo "  fresh environment, uv sync --locked: exit $?; installed copy: $(mark)"; echo "  uv.lock's idna: $(grep -A6 '^name = "idna"' uv.lock | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-500)";;
  poetry) uvx -q poetry install -q >> "$W/poetry.log" 2>&1; echo "  fresh environment, poetry install: exit $?; installed copy: $(mark)"; echo "  poetry.lock's idna: $(grep -B1 -A14 '^name = "idna"' poetry.lock | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-600)";;
esac
after after "$W/proj"
