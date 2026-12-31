#!/bin/bash
# usage: [PV=2027.0.0] rows.sh <work dir> <cli> <port> <hosted|vendored> <shape>
# The other project shapes Pipenv 2027.0.0 added, each with an in-project `.venv` (the placement #3151 leaves
# readable). Shapes:
#   named     pyproject.toml with `[tool.pipenv] pylock_name = "prod"`: the only lock is pylock.prod.toml
#   pylockonly  a Pipfile with `[pipenv] lock_format = "pylock"`: Pipfile and pylock.toml, no Pipfile.lock
#   group     `pipenv new --app`, idna in the default group, six in `--group dev`
#   optional  a library (`pipenv new`, setuptools), idna a dependency, six under `--optional extra`
#   lib       a library (`pipenv new --backend hatchling`), six and idna its dependencies
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running. The scan; `pipenv sync` (and
# `sync --dev` / `--all`), `install --deploy` and `verify` in fresh clones; `vex`; the check; the undo.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; SHAPE=$5; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/$SHAPE-$MODE; rm -rf "$d" "$d"-* "$d".*; mkdir -p "$d"; LOCK=pylock.toml; SYNCX=
case $SHAPE in
  named) printf '[dependency-groups]\napp = []\n\n[tool.pipenv]\npylock_name = "prod"\n' > "$d/pyproject.toml"; LOCK=pylock.prod.toml
    (cd "$d" && pe install six==1.16.0 idna==3.6 > "$d.make.log" 2>&1);;
  pylockonly) printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n\n[pipenv]\nlock_format = "pylock"\n' > "$d/Pipfile"
    (cd "$d" && pe install > "$d.make.log" 2>&1);;
  group) (cd "$W" && rm -rf demo-$MODE && pe new --app demo-$MODE --yes >/dev/null 2>&1 && mv demo-$MODE/* demo-$MODE/.gitignore "$d"/ && rmdir demo-$MODE)
    (cd "$d" && pe install idna==3.6 > "$d.make.log" 2>&1 && pe install --group dev six==1.16.0 >> "$d.make.log" 2>&1); SYNCX=--dev;;
  optional) (cd "$W" && rm -rf demo-$MODE && pe new demo-$MODE --yes >/dev/null 2>&1 && cp -a demo-$MODE/. "$d"/ && rm -rf demo-$MODE)
    (cd "$d" && pe install idna==3.6 > "$d.make.log" 2>&1 && pe install --optional extra six==1.16.0 >> "$d.make.log" 2>&1); SYNCX="--extras extra";;
  lib) (cd "$W" && rm -rf demo-$MODE && pe new demo-$MODE --backend hatchling --yes >/dev/null 2>&1 && cp -a demo-$MODE/. "$d"/ && rm -rf demo-$MODE)
    (cd "$d" && pe install six==1.16.0 idna==3.6 > "$d.make.log" 2>&1);;
esac
[ $? = 0 ] || { echo "pipenv could not make the $SHAPE project"; tail -4 "$d.make.log"; exit 1; }
cd "$d"; git init -q .; grep -q '^.venv' .gitignore 2>/dev/null || printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base; git tag base
entry() { python3 - "$1" "$LOCK" <<'PY'
import sys,re,os
p=sys.argv[1]+'/'+sys.argv[2]
if not os.path.exists(p): print('no', sys.argv[2], '(locks here:', ' '.join(sorted(f for f in os.listdir(sys.argv[1]) if 'lock' in f)) + ')'); sys.exit()
t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
if not m: print('six: absent | packages:', ','.join(re.findall(r'^name = "([^"]+)"', t, re.M))); sys.exit()
b=m.group(1); kind='PIN' if ('.socket/' in b or '/patch/' in b or '127.0.0.1' in b) else 'upstream'
keys=sorted(set(re.findall(r'^([a-z-]+) = ', b, re.M))); mk=re.search(r'^marker = (.*)$', b, re.M)
print('six: %s keys=%s%s' % (kind, ','.join(keys), ' marker=' + mk.group(1) if mk else ''), '| packages:', ','.join(re.findall(r'^name = "([^"]+)"', t, re.M)))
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
for w in (e.get('warnings') or []): print('     warning', w.get('code'), '|', (w.get('detail') or '')[:300])
for ev in e.get('events',[]):
    if ev.get('action') not in ('applied',): print('     event', ev.get('action'), ev.get('purl'), ev.get('errorCode'), '|', (ev.get('reason') or ev.get('error') or '')[:300])" "$d.scan.json" 2>/dev/null
echo "  files the scan changed: $(git status --short | tr '\n' ' ')"
echo "  after:  $(entry .); installed six: $(six .)"
$G add -A; $G commit -qm scanned --allow-empty
fresh() { # label, pipenv args
  local label=$1; shift; local c="$d-$(echo $label | tr ' ' _)"; rm -rf "$c"; git clone -q "$d" "$c"
  ( cd "$c"; pe "$@" > "$c.log" 2>&1; code=$?
    echo "  fresh clone, pipenv $label: exit $code; six: $(six .); lock $(git diff --quiet -- $LOCK && echo unchanged || echo CHANGED: $(entry .)); $(grep -m1 -i 'error\|mismatch\|out of date\|refus\|hash' "$c.log" | cut -c1-220)" )
}
fresh "sync" sync
[ -n "$SYNCX" ] && fresh "sync $SYNCX" sync $SYNCX
fresh "install --deploy" install --deploy $SYNCX
c0="$d-sync"; [ -n "$SYNCX" ] && c0="$d-$(echo "sync $SYNCX" | tr ' ' _)"
( cd "$c0"; pe verify > "$d.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$d.verify.log" | cut -c1-160)"
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; fi; vc=$?
  echo "    vex (in the $(basename $c0 | sed "s/^$SHAPE-$MODE-//") clone; six there: $(six .)): exit $vc; $(python3 -c "import json;d=json.load(open('vex.json'));print([ (s['status'], s.get('justification'), [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])][:2]) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$d.vex.out" | head -2 | cut -c1-240 | tr '\n' ' '))"
  [ $MODE = vendored ] && { sp vendor --check --json > "$d.vcheck.json" 2>/dev/null; echo "    vendor --check: exit $?"; }
  sp apply --check $( [ $MODE = hosted ] && echo $API || echo --offline ) > "$d.acheck.out" 2>&1; echo "    apply --check: exit $? $(grep -v '^$' "$d.acheck.out" | head -1 | cut -c1-200)" )
if [ -n "$SYNCX" ]; then ( cd "$d-sync"; rm -f vex.json
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$d.vex0.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$d.vex0.out" 2>&1; fi; vc=$?
  echo "    vex (in the plain sync clone; six there: $(six .)): exit $vc; $(python3 -c "import json;d=json.load(open('vex.json'));print([ (s['status'], s.get('justification'), [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])][:2]) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$d.vex0.out" | head -2 | cut -c1-240 | tr '\n' ' '))" ); fi
fresh "install certifi" install certifi
fresh "lock" lock
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; else sp rollback --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; fi; echo "  undo: exit $? $(summ "$d.undo.json")"
for f in $(git ls-files); do git diff --quiet base -- $f || echo "    $f: differs from before the scan"; done; echo "    untracked after the undo: $(git status --short | grep '^??' | tr '\n' ' ')"
echo "    after the undo: $(entry .)"
