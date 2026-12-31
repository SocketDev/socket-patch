#!/bin/bash
# usage: [PV=2027.0.0] remedy.sh <work dir> <cli> <port> <hosted|vendored> <setting>
# A Pipfile project whose only lock is pylock.toml, and the refusal's printed remedy ("run `pipenv lock` to
# write a Pipfile.lock and re-run the scan") followed with the real Pipenv. <setting> is the `[pipenv]` line:
#   format-pylock   lock_format = "pylock"     (Pipenv 2027.0.0)
#   use-pylock      use_pylock = true, the Pipfile.lock deleted (the 2026 shape the guard was written for)
#   none            no setting, a pylock.toml and no Pipfile.lock (2027.0.0 then defaults to "pylock")
# Then the control for the guard's premise: the same project pinned through `lock_format = "both"`, the
# Pipfile.lock deleted and the setting moved to "pylock": does `pipenv sync` install the pylock's pin?
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; SET=$5; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
PIPFILE='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n'
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
pin() { python3 - "$1" <<'PY'
import sys,re,os,json
d=sys.argv[1]; out=[]
p=d+'/pylock.toml'
if os.path.exists(p):
    t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
    b=m.group(1) if m else ''
    out.append('pylock.toml six: ' + ('absent' if not m else ('PIN' if ('.socket/' in b or '/patch/' in b or '127.0.0.1' in b) else 'upstream') + ' keys=' + ','.join(sorted(set(re.findall(r'^([a-z-]+) = ', b, re.M))))))
else: out.append('no pylock.toml')
p=d+'/Pipfile.lock'
if os.path.exists(p):
    e=json.load(open(p))['default'].get('six',{}); s=json.dumps(e)
    out.append('Pipfile.lock six: ' + ('PIN' if ('.socket/' in s or '/patch/' in s or '127.0.0.1' in s) else 'upstream') + ' keys=' + ','.join(sorted(e)))
else: out.append('no Pipfile.lock')
print('; '.join(out))
PY
}
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json:', open(sys.argv[1]).read()[:200].replace(chr(10),' ')); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])
for w in (e.get('warnings') or []):
    if 'pylock' in (w.get('code') or ''): print('       ', w.get('code'), '| …', (w.get('detail') or '')[-110:])
for ev in e.get('events',[]):
    if 'pylock' in (ev.get('errorCode') or ''): print('       ', ev.get('errorCode'), '| …', (ev.get('reason') or ev.get('error') or '')[-150:])" "$1"; }
scan() { sp scan --mode $MODE --yes --json $API > "$1" 2> "$1.err"; echo "exit $? $(summ "$1")"; }
d=$W/$SET-$MODE; rm -rf "$d" "$d"-* "$d".*; mkdir -p "$d"; cd "$d"
case $SET in
  format-pylock) printf "$PIPFILE"'\n[pipenv]\nlock_format = "pylock"\n' > Pipfile; pe install > "$d.make.log" 2>&1;;
  use-pylock) printf "$PIPFILE"'\n[pipenv]\nuse_pylock = true\n' > Pipfile; pe install > "$d.make.log" 2>&1; rm -f Pipfile.lock;;
  none) printf "$PIPFILE"'\n[pipenv]\nlock_format = "pylock"\n' > Pipfile; pe install > "$d.make.log" 2>&1; printf "$PIPFILE" > Pipfile; pe lock >> "$d.make.log" 2>&1;;
esac
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
echo "== Pipenv $PV, $MODE, $SET: files $(git ls-files | tr '\n' ' '); $(pin .)"
echo "  scan: $(scan "$d.scan1.json")"
echo "    files the scan changed: $(git status --short | tr '\n' ' ')"
pe lock > "$d.lock.log" 2>&1; echo "  the remedy, pipenv lock: exit $?; wrote: $(git status --short | tr '\n' ' '); $(pin .)"
$G add -A; $G commit -qm relocked --allow-empty
echo "  the scan again: $(scan "$d.scan2.json")"
echo "    files the scan changed: $(git status --short | tr '\n' ' '); $(pin .)"
$G add -A; $G commit -qm rescanned --allow-empty
c=$d-clone; git clone -q "$d" "$c"; (cd "$c" && pe sync > "$c.log" 2>&1; echo "  fresh clone, pipenv sync: exit $?; six: $(six .)")
# the guard's premise on this release (PREMISE_OLD=1: `use_pylock = true`, the spelling releases before 2027 know)
BOTH='lock_format = "both"'; [ -n "${PREMISE_OLD:-}" ] && BOTH='use_pylock = true'
p=$W/premise-$MODE; rm -rf "$p" "$p"-* "$p".*; mkdir -p "$p"; cd "$p"
printf "$PIPFILE"'\n[pipenv]\n'"$BOTH"'\n' > Pipfile; pe lock > "$p.make.log" 2>&1
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
echo "== the premise, Pipenv $PV, $MODE: $BOTH: $(pin .)"
echo "  scan: $(scan "$p.scan.json"); $(pin .)"
git rm -q -f --cached Pipfile.lock 2>/dev/null; rm -f Pipfile.lock; sed -i 's/lock_format = "both"/lock_format = "pylock"/' Pipfile; $G add -A; $G commit -qm 'pylock alone'
echo "  Pipfile.lock deleted, $(grep -A1 '^\[pipenv\]' Pipfile | tail -1): files $(git ls-files | tr '\n' ' ')"
c=$p-clone; git clone -q "$p" "$c"; (cd "$c" && pe sync > "$c.log" 2>&1; echo "  fresh clone, pipenv sync: exit $?; six: $(six .); pylock $(git diff --quiet -- pylock.toml && echo unchanged || echo CHANGED); $(pin .)"
  pe verify > "$c.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$c.verify.log" | cut -c1-120)"
  pe install --deploy > "$c.deploy.log" 2>&1; echo "    pipenv install --deploy: exit $?; six: $(six .); pylock $(git diff --quiet -- pylock.toml && echo unchanged || echo CHANGED)"
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$c.vex.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$c.vex.out" 2>&1; fi
  echo "    vex: exit $?; $(python3 -c "import json;d=json.load(open('vex.json'));print([(s['status'], s.get('justification')) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$c.vex.out" | head -2 | cut -c1-300 | tr '\n' ' '))")
