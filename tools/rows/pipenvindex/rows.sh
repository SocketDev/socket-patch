#!/bin/bash
# usage: [PV=2027.0.5] rows.sh <new work dir> <cli> <port> <hosted|vendored> <cmd|hand|pipfile> <six wheel> <index port>
# A Pipenv project that takes the patched package from a SECOND index. Pipenv 2027.0.4 records the index of
# `pipenv install --index <url> <pkg>` in a pyproject.toml project as `[tool.pipenv.overrides.packages]
# <pkg> = {index = "<name>"}` (before it, the command dropped the index there).
#   cmd      `pipenv new --app`, `pipenv install idna==3.6`, then `pipenv install --index
#            http://127.0.0.1:<index port>/simple six==1.16.0` (2027.0.4 and later write the override). PyPI is
#            written as a `[[tool.pipenv.source]]` by hand first: with the implicit default alone, the command
#            makes its index the only source and the lock of idna fails.
#   hand     the same project with the source and override tables written by hand, then `pipenv lock`
#   pipfile  the control: a Pipfile with a second `[[source]]` and `six = {version = "==1.16.0", index = "local"}`
# The index is a static PEP 503 tree served by `python3 -m http.server` on <index port> (started here, stopped
# by pid at the end). `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running.
# Then as ../pipenvpyproject/rows.sh: the scan; `sync`, `install --deploy`, `verify` in fresh clones; `vex`;
# three Pipenv commands after the pin; the undo against the pre-scan commit; then `sync`, `install --deploy` and
# `verify` in fresh clones of the undone project. INTERNAL=1: the index serves its own build of six 1.16.0
# (`INTERNAL_BUILD = True` in six.py), so the rows can say whose build a venv holds. The work directory must be new.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; SHAPE=$5; WHEEL=$6; IPORT=$7; PV=${PV:-2027.0.5}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
mkdir -p "$W/idx/simple/six" "$W/idx/files"; cp "$WHEEL" "$W/idx/files/"; wn=$(basename "$WHEEL")
# INTERNAL=1: the index serves its own build of the release (a line `INTERNAL_BUILD = True` added to six.py, RECORD rewritten).
[ "${INTERNAL:-0}" = 1 ] && python3 -I - "$WHEEL" "$W/idx/files/$wn" <<'PY'
import sys,zipfile,hashlib,base64
src,dst=sys.argv[1:3]; zin=zipfile.ZipFile(src); out=zipfile.ZipFile(dst,'w',zipfile.ZIP_DEFLATED); rec=None; new={}
for i in zin.infolist():
    data=zin.read(i.filename)
    if i.filename.endswith('.dist-info/RECORD'): rec=i; continue
    if i.filename=='six.py': data+=b'\nINTERNAL_BUILD = True\n'
    new[i.filename]=data; out.writestr(i,data)
lines=[]
for n,dta in new.items():
    lines.append('%s,sha256=%s,%d' % (n, base64.urlsafe_b64encode(hashlib.sha256(dta).digest()).rstrip(b'=').decode(), len(dta)))
lines.append(rec.filename+',,'); out.writestr(rec,'\n'.join(lines)+'\n'); out.close()
PY
wh=$(sha256sum "$W/idx/files/$wn" | cut -d' ' -f1)
printf '<!DOCTYPE html><html><body><a href="six/">six</a></body></html>\n' > "$W/idx/simple/index.html"
printf '<!DOCTYPE html><html><body><a href="../../files/%s#sha256=%s">%s</a></body></html>\n' "$wn" "$wh" "$wn" > "$W/idx/simple/six/index.html"
( cd "$W/idx" && exec python3 -I -m http.server "$IPORT" --bind 127.0.0.1 > "$W/idx.log" 2>&1 ) & IPID=$!
trap 'kill $IPID 2>/dev/null' EXIT; sleep 1
IDX=http://127.0.0.1:$IPORT/simple
d=$W/$SHAPE-$MODE; mkdir -p "$d"
case $SHAPE in
  cmd)
    (cd "$W" && pe new --app demo --yes >/dev/null 2>&1 && mv demo/* demo/.gitignore "$d"/ && rmdir demo)
    (cd "$d" && pe install idna==3.6 > "$d.make.log" 2>&1 && printf '\n[[tool.pipenv.source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n' >> pyproject.toml && pe install --index $IDX six==1.16.0 >> "$d.make.log" 2>&1) || { echo "pipenv install --index failed"; tail -6 "$d.make.log"; exit 1; };;
  hand)
    (cd "$W" && pe new --app demo --yes >/dev/null 2>&1 && mv demo/* demo/.gitignore "$d"/ && rmdir demo)
    (cd "$d" && pe install six==1.16.0 idna==3.6 > "$d.make.log" 2>&1) || { echo "pipenv install failed"; tail -3 "$d.make.log"; exit 1; }
    printf '\n[[tool.pipenv.source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[[tool.pipenv.source]]\nname = "local"\nurl = "%s"\nverify_ssl = false\n\n[tool.pipenv.overrides.app]\nsix = {index = "local"}\n' "$IDX" >> "$d/pyproject.toml"
    (cd "$d" && pe lock >> "$d.make.log" 2>&1) || { echo "pipenv lock failed"; tail -6 "$d.make.log"; exit 1; };;
  pipfile)
    printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[[source]]\nurl = "%s"\nverify_ssl = false\nname = "local"\n\n[packages]\nsix = {version = "==1.16.0", index = "local"}\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' "$IDX" > "$d/Pipfile"
    (cd "$d" && pe lock > "$d.make.log" 2>&1 && pe sync >> "$d.make.log" 2>&1) || { echo "pipenv lock failed"; tail -6 "$d.make.log"; exit 1; };;
esac
cd "$d"; git init -q .; grep -q '^.venv' .gitignore 2>/dev/null || printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base; git tag base
LOCK=pylock.toml; [ $SHAPE = pipfile ] && LOCK=Pipfile.lock
echo "== Pipenv $PV, $SHAPE, $MODE: files $(git ls-files | tr '\n' ' ')"
echo "  the manifest's index lines: $(grep -h -i -A4 'pipenv.source\|overrides\|^six\|"six\|name = "local"' pyproject.toml Pipfile 2>/dev/null | grep -v '^--$\|^$' | tr '\n' '|' | cut -c1-460)"
entry() { python3 -I - "$1" <<'PY'
import sys,re,os,json
p=sys.argv[1]
if os.path.exists(p+'/Pipfile.lock') and not os.path.exists(p+'/pylock.toml'):
    d=json.load(open(p+'/Pipfile.lock'))['default']; e=d.get('six')
    if e is None: print('six: absent'); sys.exit()
    src=e.get('file') or e.get('path') or ''
    print('six: %s keys=%s index=%s' % ('PIN' if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), e.get('index')), '| packages:', ','.join(sorted(d))); sys.exit()
p=p+'/pylock.toml'
if not os.path.exists(p): print('no lock'); sys.exit()
t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
if not m: print('six: absent'); sys.exit()
b=m.group(1); kind='PIN' if ('.socket/' in b or '/patch/' in b) else 'upstream'
keys=sorted(set(re.findall(r'^([a-z-]+) = ', b, re.M)))
idx=re.search(r'^index = "([^"]*)"', b, re.M)
print('six: %s keys=%s index=%s' % (kind, ','.join(keys), idx.group(1) if idx else None), '| packages:', ','.join(re.findall(r'^name = "([^"]+)"', t, re.M)))
PY
}
summ() { python3 -I -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json:', open(sys.argv[1]).read()[:200].replace(chr(10),' ')); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])})
print(e.get('status'), s, [c for c in codes if c])" "$1"; }
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || { grep -q '^INTERNAL_BUILD' "$f" && echo "the index's build" || echo "PyPI's build"; }) || echo "not installed"; }
echo "  before: $(entry .); installed six: $(six .)"
sp scan --mode $MODE --yes --json $API > "$d.scan.json" 2> "$d.scan.err"; echo "  scan: exit $? $(summ "$d.scan.json")"
python3 -I -c "
import json,sys
e=json.load(open(sys.argv[1]))
for w in (e.get('warnings') or []): print('     warning', w.get('code'), '|', (w.get('detail') or '')[:260])
for ev in e.get('events',[]):
    if ev.get('action') not in ('applied',): print('     event', ev.get('action'), ev.get('purl'), ev.get('errorCode'), '|', (ev.get('reason') or ev.get('error') or '')[:260])" "$d.scan.json" 2>/dev/null
echo "  files the scan changed: $(git status --short | tr '\n' ' ')"
echo "  after:  $(entry .)"
$G add -A; $G commit -qm scanned --allow-empty
fresh() { # label, pipenv args
  local label=$1; shift; local c="$d-$(echo $label | tr ' ' _)"; git clone -q "$d" "$c"
  ( cd "$c"; pe "$@" > "$c.log" 2>&1; code=$?
    echo "  fresh clone, pipenv $label: exit $code; six: $(six .); lock $(git diff --quiet -- $LOCK && echo unchanged || echo CHANGED: $(entry .)); $(grep -m1 -i 'error\|mismatch\|out of date\|refus\|cannot\|different' "$c.log" | cut -c1-220)" )
}
fresh "sync" sync
fresh "install --deploy" install --deploy
( cd "$d-sync"; pe verify > "$d.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$d.verify.log" | cut -c1-160)"
  if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$d.vex.out" 2>&1; fi; vc=$?
  echo "    vex: exit $vc; $(python3 -I -c "import json;d=json.load(open('vex.json'));print([ (s['status'], [sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])][:2]) for s in d.get('statements',[])])" 2>/dev/null || (grep -v '^$' "$d.vex.out" | head -2 | cut -c1-240 | tr '\n' ' '))"
  [ $MODE = vendored ] && { sp vendor --check --json > "$d.vcheck.json" 2>/dev/null; echo "    vendor --check: exit $?"; } )
fresh "install certifi" install certifi
fresh "lock" lock
fresh "update idna" update idna
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; else sp rollback --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; fi; echo "  undo: exit $? $(summ "$d.undo.json")"
for f in $(git ls-files); do git diff --quiet base -- $f || echo "    $f: differs from before the scan: $(git diff base -- $f | grep '^[-+]' | grep -v '^+++\|^---' | head -6 | tr '\n' '|' | cut -c1-400)"; done; echo "    untracked after the undo: $(git status --short | grep '^??' | tr '\n' ' ')"
echo "    after the undo: $(entry .)"
$G add -A; $G commit -qm undone --allow-empty
fresh "sync after the undo" sync
fresh "install --deploy after the undo" install --deploy
( cd "$d-sync_after_the_undo"; pe verify > "$d.verify2.log" 2>&1; echo "    pipenv verify after the undo: exit $? $(tail -1 "$d.verify2.log" | cut -c1-160)" )
