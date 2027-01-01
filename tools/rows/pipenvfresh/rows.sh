#!/bin/bash
# usage: [PV=2027.0.3] rows.sh <work dir> <cli> <port> <hosted|vendored>
# The project `pipenv install six==1.16.0` leaves in an EMPTY directory: the fixture of the docker test
# `pipenv_vendor_fresh_checkout_install_and_revert` (#3160). Pipenv 2026.20.3 and older write Pipfile and
# Pipfile.lock there; 2027.0.0 and newer write pyproject.toml and pylock.toml.
# The scan under --json (exit, status, every code), Pipenv's own installs in fresh clones, then the pin's
# sha256 zeroed in the lock and (vendored) the committed wheel swapped for the registry's, and the undo.
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running. No `rm -rf`: each run has its own directory.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.3}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 PIP_NO_CACHE_DIR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
codes() { python3 -I - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print("unparsed:", e); sys.exit()
out=[]
def walk(x):
    if isinstance(x,dict):
        for k in ("errorCode","code"):
            if isinstance(x.get(k),str): out.append(x[k])
        for v in x.values(): walk(v)
    elif isinstance(x,list):
        for v in x: walk(v)
walk(d); print("status", d.get("status"), "codes", sorted(set(out)))
PY
}
SHAPE=${SHAPE:-empty}; d=$W/fresh-$SHAPE-$MODE-$PV-$$; mkdir -p "$d"; cd "$d"
# SHAPE=pipfile: a Pipfile with a source and no package written first, as the other suites' fixtures do.
[ $SHAPE = pipfile ] && printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe install six==1.16.0 > "$d.make.log" 2>&1; echo "== Pipenv $PV, $SHAPE directory, pipenv install six==1.16.0: exit $?; files: $(ls -A | grep -v '^\.venv$' | tr '\n' ' ')"
mv .venv "$d.venv-made"
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base; git tag base
sp scan --mode $MODE --yes --json $API > "$d.scan.json" 2> "$d.scan.err"; echo "  scan --mode $MODE --yes --json: exit $?; $(codes "$d.scan.json"); changed: $(git status --short | tr '\n' ' ')"
$G add -A; $G commit -qm scanned --allow-empty; git tag scanned
try() { # label
  local c="$d-$1"; git clone -q "$d" "$c"
  ( cd "$c"; pe sync > "$c.sync.log" 2>&1; echo "    fresh clone, pipenv sync: exit $?; six: $(six .); $(grep -m1 -i 'do not match\|mismatch\|hash' "$c.sync.log" | cut -c1-150)"
    mv .venv "$c.venv-sync" 2>/dev/null; pe install --deploy > "$c.deploy.log" 2>&1; echo "    pipenv install --deploy: exit $?; six: $(six .); $(grep -m1 -i 'do not match\|mismatch\|hash' "$c.deploy.log" | cut -c1-150)"
    pe verify > "$c.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$c.verify.log" | cut -c1-100)" )
}
echo "  the pin as the scan wrote it:"; try asis
python3 -I - <<'PY'
import re,os,json
z='0'*64; n=[]
if os.path.exists('pylock.toml'):
    t=open('pylock.toml').read()
    m=re.search(r'(\[\[packages\]\]\nname = "six"\n.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
    b=re.sub(r'[0-9a-f]{64}', z, m.group(1)); n.append('pylock.toml: %d' % len(re.findall(r'[0-9a-f]{64}', m.group(1))))
    open('pylock.toml','w').write(t[:m.start()]+b+t[m.end():])
if os.path.exists('Pipfile.lock'):
    e=json.load(open('Pipfile.lock')); s=json.dumps(e['default']['six']); n.append('Pipfile.lock: %d' % len(re.findall(r'[0-9a-f]{64}', s)))
    e['default']['six']=json.loads(re.sub(r'[0-9a-f]{64}', z, s)); json.dump(e, open('Pipfile.lock','w'), indent=4, sort_keys=True); open('Pipfile.lock','a').write('\n')
print('  the pin\'s sha256 zeroed (' + '; '.join(n) + '):')
PY
$G add -A; $G commit -qm 'tampered pin'; try zeroed
git reset -q --hard scanned
if [ $MODE = vendored ] && [ -n "${UPSTREAM_WHEEL:-}" ]; then
  w=$(git ls-files | grep '\.whl$' | head -1)
  if [ -n "$w" ]; then cp "$UPSTREAM_WHEEL" "$w"; echo "  the committed wheel $w swapped for the registry's (the lock untouched):"; $G add -A; $G commit -qm 'swapped wheel'; try swapped; git reset -q --hard scanned; else echo "  no committed wheel"; fi
fi
if [ $MODE = vendored ]; then sp vendor --revert --json > "$d.undo.json" 2> "$d.undo.err"; echo "  vendor --revert: exit $?; $(codes "$d.undo.json")"; else sp rollback --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; echo "  rollback: exit $?; $(codes "$d.undo.json")"; fi
git diff --quiet base -- . && echo "  after the undo: the tracked files equal the commit before the scan; left: $(git status --short --ignored | grep -v '^ [DM] ' | tr '\n' ' ')" || echo "  after the undo, against the commit before the scan: $(git diff --stat base -- . | tail -1)"
