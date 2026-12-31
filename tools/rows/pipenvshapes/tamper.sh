#!/bin/bash
# usage: [PV=2027.0.0] tamper.sh <work dir> <cli> <port> <shape>
# Does Pipenv check the hash of the hosted pin it installs? The docs' sentence ("A tampered hosted reference
# fails to install on every supported release", docs/testing/pipenv-compatibility.md) per project shape:
#   pipfile    Pipfile and Pipfile.lock (the control: the `file` entry's `#sha256=` fragment and `hashes`)
#   pyproject  pyproject.toml and pylock.toml alone (Pipenv 2027.0.0): the pylock `archive` entry
#   both       Pipfile, `lock_format = "both"`: Pipfile.lock and pylock.toml (Pipenv reads the Pipfile.lock)
#   pylockonly `both`, then the Pipfile.lock deleted and `lock_format = "pylock"`: the shape the scan refuses
#              (#2825, #3015). BOTH='use_pylock = true' spells the setting for releases before 2026.14.2.
# After the hosted scan the pin's sha256 is replaced with zeros in every lock that holds it; then, in fresh
# clones with an empty pip cache: `pipenv sync`, `pipenv install --deploy`, `pipenv verify`. The second
# control corrupts a registry hash (idna's wheel) the same way.
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; SHAPE=$4; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 PIP_NO_CACHE_DIR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
PIPFILE='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n'
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
d=$W/$SHAPE; rm -rf "$d" "$d"-* "$d".*; mkdir -p "$d"; cd "$d"
case $SHAPE in
  pipfile) printf "$PIPFILE" > Pipfile; pe lock > "$d.make.log" 2>&1;;
  pyproject) printf '[dependency-groups]\napp = []\n' > pyproject.toml; pe install six==1.16.0 idna==3.6 > "$d.make.log" 2>&1; rm -rf .venv;;
  both|pylockonly) printf "$PIPFILE"'\n[pipenv]\n'"${BOTH:-lock_format = \"both\"}"'\n' > Pipfile; pe lock > "$d.make.log" 2>&1;;
esac
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
sp scan --mode hosted --yes --json $API > "$d.scan.json" 2> "$d.scan.err"; echo "== Pipenv $PV, $SHAPE: files $(git ls-files | tr '\n' ' '); hosted scan: exit $?; rewrote: $(git status --short | tr '\n' ' ')"
if [ $SHAPE = pylockonly ]; then git rm -q -f --cached Pipfile.lock; rm -f Pipfile.lock; [ -z "${BOTH:-}" ] && sed -i 's/lock_format = "both"/lock_format = "pylock"/' Pipfile; echo "  Pipfile.lock deleted; [pipenv] $(grep -A1 '^\[pipenv\]' Pipfile | tail -1)"; fi
$G add -A; $G commit -qm scanned --allow-empty; git tag scanned
try() { # label
  local c="$d-$1"; rm -rf "$c"; git clone -q "$d" "$c"
  ( cd "$c"; pe sync > "$c.sync.log" 2>&1; echo "    fresh clone, pipenv sync: exit $?; six: $(six .); idna: $(ls .venv/lib/python*/site-packages 2>/dev/null | grep -c '^idna$'); $(grep -m1 -i 'do not match\|mismatch\|hash' "$c.sync.log" | cut -c1-150)"
    rm -rf .venv; pe install --deploy > "$c.deploy.log" 2>&1; echo "    pipenv install --deploy: exit $?; six: $(six .); $(grep -m1 -i 'do not match\|mismatch\|hash' "$c.deploy.log" | cut -c1-150)"
    pe verify > "$c.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$c.verify.log" | cut -c1-100)" )
}
echo "  the pin as the scan wrote it:"; try asis
python3 - <<'PY'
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
$G add -A; $G commit -qm 'tampered pin'; try tampered
git reset -q --hard scanned
python3 - <<'PY'
import re,os,json
z='0'*64; n=[]
if os.path.exists('pylock.toml'):
    t=open('pylock.toml').read()
    m=re.search(r'(\[\[packages\]\]\nname = "idna"\n.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)', t, re.S)
    b=re.sub(r'[0-9a-f]{64}', z, m.group(1)); n.append('pylock.toml: %d' % len(re.findall(r'[0-9a-f]{64}', m.group(1))))
    open('pylock.toml','w').write(t[:m.start()]+b+t[m.end():])
if os.path.exists('Pipfile.lock'):
    e=json.load(open('Pipfile.lock')); s=json.dumps(e['default']['idna']); n.append('Pipfile.lock: %d' % len(re.findall(r'[0-9a-f]{64}', s)))
    e['default']['idna']=json.loads(re.sub(r'[0-9a-f]{64}', z, s)); json.dump(e, open('Pipfile.lock','w'), indent=4, sort_keys=True); open('Pipfile.lock','a').write('\n')
print('  control, the registry hashes of idna zeroed (' + '; '.join(n) + '):')
PY
$G add -A; $G commit -qm 'tampered registry entry'; try control
git reset -q --hard scanned
