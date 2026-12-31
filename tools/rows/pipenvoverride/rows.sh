#!/bin/bash
# usage: [PV=2027.0.0] rows.sh <new work dir> <cli> <port> <hosted|vendored> <path|url|control> <idna 3.6 wheel>
# A Pipenv 2027 project kept in pyproject.toml whose own manifest gives the patched package a source:
# `[tool.pipenv.overrides]` holds the `path` (a wheel in the repository) or the `file` URL (the registry's
# own wheel) that `pipenv install <wheel>` records. `control` has no override. Then the scan, what a fresh
# clone installs, `vex`, the undo. `../pypi/pyapi.py <port> <log> <idna wheel> idna 3.6 idna/core.py` running.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; ROW=$5; WHEEL=$(cd "$(dirname "$6")" && pwd)/$(basename "$6"); PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
URL=https://files.pythonhosted.org/packages/c2/e7/a82b05cf63a603df6e68d59ae6a68bf5064484a0718ea5033660af4b54a9/idna-3.6-py3-none-any.whl
(cd "$W" && pe new --app demo --yes > "$W/new.log" 2>&1) || { echo "pipenv new failed"; tail -3 "$W/new.log"; exit 1; }
d=$W/demo; cd "$d"
case $ROW in
  path) mkdir wheels; cp "$WHEEL" wheels/; pe install six==1.16.0 > "$W/make.log" 2>&1
        printf '\n[tool.pipenv.overrides.app]\nidna = {path = "./wheels/%s"}\n' "$(basename "$WHEEL")" >> pyproject.toml   # `pipenv install <path>` wants PEP 508 here
        pe lock >> "$W/make.log" 2>&1 && pe sync >> "$W/make.log" 2>&1;;
  url) pe install six==1.16.0 "idna @ $URL" > "$W/make.log" 2>&1;;
  control) pe install six==1.16.0 idna==3.6 > "$W/make.log" 2>&1;;
esac || { echo "pipenv install failed"; tail -3 "$W/make.log"; exit 1; }
git init -q . 2>/dev/null; grep -q '^.venv' .gitignore 2>/dev/null || printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
entry() { python3 - <<'PY'
import re,os
t=open('pylock.toml').read(); m=re.search(r'\[\[packages\]\]\nname = "idna"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
if not m: print('idna: absent from pylock.toml'); raise SystemExit
b=m.group(1); kind='SOCKET PIN' if ('.socket/' in b or '/patch/' in b) else 'as Pipenv wrote it'
print('pylock idna: %s; %s' % (kind, ' '.join(l.strip()[:90] for l in b.splitlines() if re.match(r'\s*(version|path|url|\[packages)', l))))
PY
}
ovr() { python3 -c "
import tomllib; d=tomllib.load(open('pyproject.toml','rb')); print('overrides:', d.get('tool',{}).get('pipenv',{}).get('overrides') or 'none')"; }
mark() { f=$(ls "$1"/.venv/lib/python*/site-packages/idna/core.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo upstream) || echo "not installed"; }
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('no json:', open(sys.argv[1]).read()[:160].replace(chr(10),' ')); sys.exit()
if 'statements' in e: print('vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])} - {None})
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, codes)
for ev in e.get('events',[]):
    if ev.get('errorCode'): print('       ', ev.get('errorCode'), '|', (ev.get('error') or '')[:230])
for w in (e.get('warnings') or []): print('        warning', w.get('code'), '|', (w.get('detail') or '')[:230])" "$1"; }
echo "== Pipenv $PV, $MODE, $ROW: $(ovr); $(entry)"
sp scan --mode $MODE --yes --json $API > "$W/scan.json" 2> "$W/scan.err"; echo "  scan --mode $MODE: exit $?; $(summ "$W/scan.json")"
echo "    changed: $(git status --short | tr '\n' ' '); $(ovr); $(entry)"
$G add -A; $G commit -qm scanned --allow-empty
c=$W/clone; git clone -q "$d" "$c"; ( cd "$c"; pe sync > "$W/sync.log" 2>&1; echo "  fresh clone, pipenv sync: exit $?; idna: $(mark .)"; rm -rf .venv; pe install --deploy > "$W/deploy.log" 2>&1; echo "  fresh clone, pipenv install --deploy: exit $?; idna: $(mark .); $(grep -m1 -i 'cannot\|out of date' "$W/deploy.log" | cut -c1-140)"; pe verify > "$W/verify.log" 2>&1; echo "  pipenv verify: exit $?" )
sp vex --product pkg:pypi/demo@0.1.0 -O "$W/vex.json" $API > "$W/vex.out" 2>&1; echo "  vex: exit $?; $( [ -s "$W/vex.json" ] && summ "$W/vex.json" || tail -1 "$W/vex.out" | cut -c1-200)"
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$W/undo.json" 2> "$W/undo.err"; else sp rollback --yes --json $API > "$W/undo.json" 2> "$W/undo.err"; fi
echo "  the undo: exit $?; $(summ "$W/undo.json" | head -1); tree equals the pre-scan commit: $(git diff --quiet HEAD~1 -- . ':!.socket' && echo yes || echo "no: $(git diff --stat HEAD~1 -- . ':!.socket' | tail -1)")"
