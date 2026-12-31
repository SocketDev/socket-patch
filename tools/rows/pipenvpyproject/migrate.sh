#!/bin/bash
# usage: [PV=2027.0.0] migrate.sh <work dir> <cli> <port> <hosted|vendored>
# A Pipfile project that already carries a patch (Pipfile.lock pinned by the scan), then `pipenv migrate`
# (Pipenv 2027.0.0: pyproject.toml and pylock.toml, the Pipfile and its lock renamed *.bak). What the
# migrated lock holds for six, what a fresh clone installs, then `vex`, `list` or `vendor --check`, a second
# scan, the undo; and the way out (`pipenv lock`, then the scan).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@" 2>&1 | grep -v 'api-token does not look\|Got: tok'; return ${PIPESTATUS[0]}; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/migrate-$MODE; rm -rf "$d" "$d"-*; mkdir -p "$d"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > "$d.make.log" 2>&1 || { echo "lock failed"; exit 1; }
git init -q .; printf '.venv/\n' > .gitignore; $G add -A; $G commit -qm base
entry() { python3 - "$1" <<'PY'
import sys,re,os
p=sys.argv[1]+'/pylock.toml'
if not os.path.exists(p): print('no pylock.toml'); sys.exit()
t=open(p).read(); m=re.search(r'\[\[packages\]\]\nname = "six"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
if not m: print('pylock.toml six: absent'); sys.exit()
b=m.group(1); print('pylock.toml six: %s, version %s' % ('PIN' if ('.socket/' in b or '/patch/' in b) else 'upstream', 'present' if re.search(r'^version = ', b, re.M) else 'ABSENT'))
PY
}
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
first() { grep -v '^$' "$1" | head -${2:-1} | cut -c1-${3:-230} | tr '\n' ' '; }
echo "== Pipenv $PV, a Pipfile project pinned by scan --mode $MODE, then pipenv migrate"
sp scan --mode $MODE --yes $API > "$d.scan.out"; echo "  scan: exit $? $(grep -m1 -E 'Switched|Vendored' "$d.scan.out" | cut -c1-100)"
$G add -A; $G commit -qm scanned
pe migrate > "$d.migrate.log" 2>&1; echo "  pipenv migrate: exit $? $(first "$d.migrate.log" 2)"
echo "  files: $(ls -A | grep -v '^.git$\|^.venv$' | tr '\n' ' ')"; echo "    $(entry .)"
$G add -A; $G commit -qm migrated
c=$d-fresh; git clone -q "$d" "$c"; (cd "$c" && pe sync > "$c.log" 2>&1; echo "  fresh clone, pipenv sync: exit $?; six: $(six .)")
cd "$c"
if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$c.vex.out"; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$c.vex.out"; fi; vc=$?
echo "    vex: exit $vc; $(python3 -c "import json;d=json.load(open('vex.json'));print([(s['status'],[sc.get('@id') for p in s.get('products',[]) for sc in p.get('subcomponents',[])]) for s in d.get('statements',[])])" 2>/dev/null) $(grep -m2 'Warning\|Error' "$c.vex.out" | cut -c1-210 | tr '\n' ' ')"; rm -f vex.json
if [ $MODE = vendored ]; then sp vendor --check > "$c.check.out"; echo "    vendor --check: exit $? $(first "$c.check.out" 1 330)"; else sp list $API > "$c.check.out"; echo "    list: exit $? $(first "$c.check.out" 1 260)"; fi
sp scan --mode $MODE --yes $API > "$c.rescan.out"; echo "    scan --mode $MODE --yes: exit $? $(grep -m3 -E 'Switched|Vendored|No patches|Error|Cannot|left to patch' "$c.rescan.out" | cut -c1-230 | tr '\n' ' ')"; echo "      $(entry .); changed: $(git status --short | tr '\n' ' ')"
if [ $MODE = vendored ]; then sp vendor --revert --yes $API > "$c.undo.out"; else sp rollback --yes $API > "$c.undo.out"; fi; echo "    undo: exit $? $(first "$c.undo.out" 2 260)"; echo "      $(entry .); changed: $(git status --short | tr '\n' ' ')"
git checkout -q -- . ; git clean -fdq -e .venv
pe lock > "$c.relock.log" 2>&1; echo "  the way out, pipenv lock: exit $?; $(entry .)"
sp scan --mode $MODE --yes $API > "$c.rescan2.out"; echo "    scan --mode $MODE --yes: exit $? $(grep -m3 -E 'Switched|Vendored|No patches|Error|Cannot|already' "$c.rescan2.out" | cut -c1-230 | tr '\n' ' ')"; echo "      $(entry .); changed: $(git status --short | tr '\n' ' ')"
if [ $MODE = hosted ]; then sp vex $API --product pkg:generic/app@1 --output vex.json > "$c.vex2.out"; else sp vex --offline --product pkg:generic/app@1 --output vex.json > "$c.vex2.out"; fi; echo "    vex: exit $? $(first "$c.vex2.out" 1 200)"
[ $MODE = vendored ] && { sp vendor --check > "$c.check2.out"; echo "    vendor --check: exit $? $(first "$c.check2.out" 1 200)"; }
