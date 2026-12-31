#!/bin/bash
# usage: [PV=2027.0.0] rows.sh <work dir> <cli> <port> <hosted|vendored> <new|mig>
# A Pipenv project whose manifest is pyproject.toml (Pipenv 2027.0.0 and later): `new` is `pipenv new --app`
# plus `pipenv install six==1.16.0 idna==3.6` (pyproject.toml and pylock.toml alone); `mig` is a Pipfile
# project after `pipenv migrate` (the same two files, Pipfile.bak and Pipfile.lock.bak beside them).
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running. The scan; `pipenv sync`,
# `pipenv install --deploy` and `pipenv verify` in fresh clones; `vex`; three Pipenv commands after the
# pin; the undo against the pre-scan commit.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; SHAPE=$5; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/$SHAPE-$MODE; rm -rf "$d" "$d"-*; mkdir -p "$d"
if [ $SHAPE = new ]; then
  (cd "$W" && rm -rf demo && pe new --app demo --yes >/dev/null 2>&1 && mv demo/* demo/.gitignore "$d"/ && rmdir demo)
  (cd "$d" && pe install six==1.16.0 idna==3.6 > "$d.make.log" 2>&1) || { echo "pipenv install failed"; tail -3 "$d.make.log"; exit 1; }
else
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > "$d/Pipfile"
  (cd "$d" && pe lock > "$d.make.log" 2>&1 && pe sync >> "$d.make.log" 2>&1 && pe migrate >> "$d.make.log" 2>&1) || { echo "pipenv migrate failed"; tail -3 "$d.make.log"; exit 1; }
fi
cd "$d"; git init -q .; grep -q '^.venv' .gitignore 2>/dev/null || printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base; git tag base
entry() { python3 - "$1" <<'PY'
import sys,re,os
p=sys.argv[1]+'/pylock.toml'
if not os.path.exists(p): print('no pylock.toml'); sys.exit()
t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
if not m: print('six: absent'); sys.exit()
b=m.group(1); kind='PIN' if ('.socket/' in b or '/patch/' in b or '127.0.0.1' in b) else 'upstream'
keys=sorted(set(re.findall(r'^([a-z-]+) = ', b, re.M)))
print('six: %s keys=%s' % (kind, ','.join(keys)), '| packages:', ','.join(re.findall(r'^name = "([^"]+)"', t, re.M)))
PY
}
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json:', open(sys.argv[1]).read()[:200].replace(chr(10),' ')); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])" "$1"; }
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
echo "== Pipenv $PV, $SHAPE, $MODE: files $(git ls-files | tr '\n' ' ')"
echo "  before: $(entry .); installed six: $(six .)"
sp scan --mode $MODE --yes --json $API > "$d.scan.json" 2> "$d.scan.err"; echo "  scan: exit $? $(summ "$d.scan.json")"
python3 -c "
import json,sys
e=json.load(open(sys.argv[1]))
for w in (e.get('warnings') or []): print('     warning', w.get('code'), '|', (w.get('detail') or '')[:260])
for ev in e.get('events',[]):
    if ev.get('action') not in ('applied',): print('     event', ev.get('action'), ev.get('purl'), ev.get('errorCode'), '|', (ev.get('reason') or ev.get('error') or '')[:260])" "$d.scan.json" 2>/dev/null
echo "  files the scan changed: $(git status --short | tr '\n' ' ')"
echo "  after:  $(entry .)"
$G add -A; $G commit -qm scanned --allow-empty
fresh() { # label, pipenv args
  local label=$1; shift; local c="$d-$(echo $label | tr ' ' _)"; rm -rf "$c"; git clone -q "$d" "$c"
  ( cd "$c"; pe "$@" > "$c.log" 2>&1; code=$?
    echo "  fresh clone, pipenv $label: exit $code; six: $(six .); lock $(git diff --quiet -- pylock.toml && echo unchanged || echo CHANGED: $(entry .)); $(grep -m1 -i 'error\|mismatch\|out of date\|refus\|hash' "$c.log" | cut -c1-220)" )
}
fresh "sync" sync
fresh "install --deploy" install --deploy
( cd "$d-sync"; pe verify > "$d.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$d.verify.log" | cut -c1-160)"
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; fi; vc=$?
  echo "    vex: exit $vc; $(python3 -c "import json;d=json.load(open('vex.json'));print([ (s['status'], [p['@id'] for p in s.get('products',[])][:1], [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])][:2]) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$d.vex.out" | head -2 | cut -c1-240 | tr '\n' ' '))"
  [ $MODE = vendored ] && { sp vendor --check --json > "$d.vcheck.json" 2>/dev/null; echo "    vendor --check: exit $?"; }
  sp apply --check $( [ $MODE = hosted ] && echo $API || echo --offline ) > "$d.acheck.out" 2>&1; echo "    apply --check: exit $? $(grep -v '^$' "$d.acheck.out" | head -1 | cut -c1-200)" )
fresh "install certifi" install certifi
fresh "lock" lock
fresh "update idna" update idna
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; else sp rollback --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; fi; echo "  undo: exit $? $(summ "$d.undo.json")"
for f in $(git ls-files); do git diff --quiet base -- $f || echo "    $f: differs from before the scan"; done; echo "    untracked after the undo: $(git status --short | grep '^??' | tr '\n' ' ')"
echo "    after the undo: $(entry .)"
