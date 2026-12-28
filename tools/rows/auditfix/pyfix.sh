#!/bin/bash
# pyfix.sh <new-work-dir> <cli> <rows-dir> <control|vendored|hosted>: `pip-audit --fix` over a
# requirements.txt that pins idna 3.6 (live advisories), before and after a scan pins it.
# The scan in <mode> against ../pypi/pyapi.py, an install into a fresh environment, then
# `pip-audit -r requirements.txt --fix`; after it the file, a fresh environment installed from
# it (uv pip and pip), the release and copy that lands, pip-audit again, and what socket-patch
# says of the tree (a dry scan, `vendor --check` in vendored mode, `vex`).
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; MODE=$4; FX=rq
PORT=${PORT:-8767}; PYAPI=$ROWS/pypi/pyapi.py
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
mark() { local sp; sp=$(ls -d "$W"/proj/${1:-.venv}/lib/python*/site-packages 2>/dev/null); [ -d "$sp/idna" ] || { echo absent; return; }; local v; v=$(ls -d $sp/idna-*.dist-info | sed 's|.*/idna-||; s|.dist-info||'); tail -1 $sp/idna/core.py | grep -q -i 'socket\|patch' && echo "$v PATCHED" || echo "$v upstream"; }
audits() {
  if [ $FX = rq ]; then run "$1" uvx -q pip-audit -r requirements.txt --progress-spinner off
  else run "$1" bash -c 'uv export -q --no-emit-project --format requirements-txt -o '"$W"'/exp.txt && uvx -q pip-audit -r '"$W"'/exp.txt --progress-spinner off'
       run "$1" uv audit; fi
  run "$1" uvx -q pip-audit --path "$(ls -d "$W"/proj/.venv/lib/python*/site-packages)" --progress-spinner off
}
mkdir proj && cd proj && git init -q .
printf 'idna==3.6\n' > requirements.txt; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt
printf '.venv/\n.venv2/\n.venv3/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== requirements.txt, idna 3.6, $MODE; installed copy: $(mark)"
run before uvx -q pip-audit -r requirements.txt --progress-spinner off
if [ $MODE != control ]; then
  sp scan --mode $MODE --yes --json
  rm -rf .venv; uv venv -q .venv; uv pip install -q --python .venv/bin/python -r requirements.txt; echo "  fresh environment, uv pip install -r requirements.txt: exit $?; installed copy: $(mark)"
  echo "  requirements.txt: $(tr '\n' '|' < requirements.txt | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-420)"
  git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm pinned
fi
out=$(uvx -q pip-audit -r requirements.txt --fix --progress-spinner off 2>&1); rc=$?; printf '%s\n' "$out" > "$W/fix.log"
echo "  \$ pip-audit -r requirements.txt --fix: exit $rc; $(printf '%s' "$out" | grep -i -E 'fixed|upgrad|vulnerabilit|error|skip|fail' | head -4 | tr -s ' ' | tr '\n' '|' | cut -c1-360)"
echo "  requirements.txt after the fix: $(tr '\n' '|' < requirements.txt | sed 's|[0-9a-f]\{40,\}|<hash>|g' | cut -c1-420); git status: $(git status --short | tr '\n' ' ')"
uv venv -q .venv2; o=$(uv pip install -q --python .venv2/bin/python -r requirements.txt 2>&1); echo "  fresh environment, uv pip install -r requirements.txt: exit $?; installed copy: $(mark .venv2) $(printf '%s' "$o" | grep -i -E 'error|mismatch|hash' | head -2 | tr '\n' '|' | cut -c1-300)"
python3 -m venv .venv3 >/dev/null 2>&1; o=$(.venv3/bin/pip install -q --disable-pip-version-check -r requirements.txt 2>&1); echo "  fresh environment, pip install -r requirements.txt: exit $?; installed copy: $(mark .venv3) $(printf '%s' "$o" | grep -i -E 'error|mismatch|hash' | head -2 | tr '\n' '|' | cut -c1-300)"
run after-fix uvx -q pip-audit -r requirements.txt --progress-spinner off
if [ $MODE != control ]; then
  sp scan --mode $MODE --dry-run --json
  [ $MODE = vendored ] && sp vendor --check --json
  sp vex --product pkg:pypi/demo@0.1.0 -O -
fi
