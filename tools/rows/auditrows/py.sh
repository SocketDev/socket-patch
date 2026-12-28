#!/bin/bash
# py.sh <new-work-dir> <cli> <rq|uv> <vendored|hosted>: does pip-audit still name a Python package
# after a scan pins it? idna 3.6 (live advisories) in a requirements.txt (rq) or a uv project (uv),
# installed by the real tool; pip-audit before the scan (the control); the scan in <mode> against
# ../pypi/pyapi.py; a reinstall into a fresh environment; pip-audit again; `vex`.
# rq: `pip-audit -r requirements.txt` and `pip-audit` over the environment.
# uv: `uv export | pip-audit -r`, `pip-audit` over the environment, and `uv audit` (needs api.osv.dev).
# PYAPI=<path to pyapi.py> (default ../pypi/pyapi.py). The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; FX=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8767}; PYAPI=${PYAPI:-$HERE/../pypi/pyapi.py}
WHEEL=idna-3.6-py3-none-any.whl
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
cd "$W"
curl -sSO https://files.pythonhosted.org/packages/c2/e7/a82b05cf63a603df6e68d59ae6a68bf5064484a0718ea5033660af4b54a9/$WHEEL || exit 1
python3 "$PYAPI" $PORT "$W/api.log" "$W/$WHEEL" idna 3.6 idna/core.py > "$W/api.out" 2>&1 & API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 2
sp() { env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-700:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:260]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:300]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -5 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
run() { # run <label> <command...>
  local label=$1; shift; local out rc; out=$(cd "$W/proj" && "$@" 2>&1); rc=$?
  local names=no; printf '%s' "$out" | grep -q -i 'idna' && names=yes
  echo "  [$label] \$ $(echo "$*" | sed "s|$W|<W>|g" | cut -c1-90)   exit $rc; names idna: $names; $(printf '%s' "$out" | grep -i -E 'vulnerabilit|No known|GHSA|PYSEC|error|skip' | head -3 | tr -s ' ' | tr '\n' '|' | cut -c1-260)"
}
mark() { tail -1 "$W"/proj/.venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q -i 'socket\|patch' && echo PATCHED || echo upstream; }
audits() {
  if [ $FX = rq ]; then run "$1" uvx -q pip-audit -r requirements.txt --progress-spinner off
  else run "$1" bash -c 'uv export -q --no-emit-project --format requirements-txt -o '"$W"'/exp.txt && uvx -q pip-audit -r '"$W"'/exp.txt --progress-spinner off'
       run "$1" uv audit; fi
  run "$1" uvx -q pip-audit --path "$(ls -d "$W"/proj/.venv/lib/python*/site-packages)" --progress-spinner off
}
mkdir proj && cd proj && git init -q .
if [ $FX = rq ]; then printf 'idna==3.6\n' > requirements.txt; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt
else printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["idna==3.6"]\n' > pyproject.toml; uv lock -q; uv sync -q; fi
printf '.venv/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $FX, idna 3.6, $MODE; installed copy: $(mark)"
audits before
sp scan --mode $MODE --yes --json
rm -rf .venv
if [ $FX = rq ]; then uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt; echo "  fresh environment, uv pip install -r requirements.txt: exit $?; installed copy: $(mark)"; echo "  requirements.txt: $(tr '\n' '|' < requirements.txt | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-400)"
else uv sync -q --locked; echo "  fresh environment, uv sync --locked: exit $?; installed copy: $(mark)"; echo "  uv.lock's idna: $(grep -A6 '^name = "idna"' uv.lock | tr '\n' '|' | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-500)"; fi
audits after
sp vex --product pkg:pypi/demo@0.1.0 -O -
