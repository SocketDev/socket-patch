#!/bin/bash
# usage: [PV=2027.0.0] usepylock.sh <work dir> <cli> <port> <hosted|vendored>
# The control beside rows.sh: a Pipfile project with `[pipenv] use_pylock = true` (Pipfile, Pipfile.lock and
# pylock.toml), scanned, then `pipenv install certifi` in a fresh clone: six's entry in both locks, `vex`,
# `vendor --check` or `list`, the undo.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@" 2>&1 | grep -v 'api-token does not look\|Got: tok'; return ${PIPESTATUS[0]}; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/usepylock-$MODE-$PV; rm -rf "$d" "$d"-*; mkdir -p "$d"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n\n[pipenv]\nuse_pylock = true\n' > Pipfile
pe lock > "$d.make.log" 2>&1 || { echo "lock failed"; tail -3 "$d.make.log"; exit 1; }
git init -q .; printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base
entries() { python3 - "$1" <<'PY'
import sys,re,os,json
r=sys.argv[1]; out=[]
p=r+'/Pipfile.lock'
if os.path.exists(p):
    e=json.load(open(p)).get('default',{}).get('six')
    out.append('Pipfile.lock six: ' + ('absent' if e is None else ('PIN' if any(k in e for k in ('file','path')) else 'upstream')+' keys='+','.join(sorted(e))))
p=r+'/pylock.toml'
if os.path.exists(p):
    t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
    if not m: out.append('pylock.toml six: absent')
    else:
        b=m.group(1); out.append('pylock.toml six: %s, version %s' % ('PIN' if ('.socket/' in b or '/patch/' in b) else 'upstream', 'present' if re.search(r'^version = ', b, re.M) else 'ABSENT'))
print(' | '.join(out))
PY
}
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
echo "== Pipenv $PV, Pipfile with use_pylock = true, $MODE: files $(git ls-files | tr '\n' ' ')"
sp scan --mode $MODE --yes $API > "$d.scan.out"; echo "  scan: exit $? $(grep -m1 -E 'Switched|Vendored' "$d.scan.out" | cut -c1-100)"; echo "    $(entries .)"
$G add -A; $G commit -qm scanned; c=$d-certifi; git clone -q "$d" "$c"; cd "$c"
pe install certifi > "$c.log" 2>&1; echo "  fresh clone, pipenv install certifi: exit $?; six: $(six .)"; echo "    $(entries .)"
if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$c.vex.out"; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$c.vex.out"; fi; vc=$?
echo "    vex: exit $vc; $(python3 -c "import json;d=json.load(open('vex.json'));print([(s['status'],[sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])]) for s in d.get('statements',[])])" 2>/dev/null) $(grep -m1 'Warning\|Error' "$c.vex.out" | cut -c1-200)"
if [ $MODE = vendored ]; then sp vendor --check > "$c.check.out"; echo "    vendor --check: exit $? $(grep -v '^$' "$c.check.out" | head -1 | cut -c1-200)"; sp vendor --revert --yes $API > "$c.undo.out"; else sp list $API > "$c.check.out"; echo "    list: exit $? $(grep -v '^$' "$c.check.out" | head -1 | cut -c1-200)"; sp rollback --yes $API > "$c.undo.out"; fi
echo "    undo: exit $? $(grep -v '^$' "$c.undo.out" | head -2 | cut -c1-240 | tr '\n' ' ')"; echo "    $(entries .)"
