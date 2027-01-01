#!/bin/bash
# usage: [PV=2027.0.5] pyproject.sh <new work dir> <cli> <port> <hosted|vendored>
# rows.sh's question in a project kept in pyproject.toml and pylock.toml (`pipenv new --app`, `pipenv install
# six==1.16.0 requests==2.25.1`), scanned; then on fresh clones with a synced venv: `pipenv install
# requests==2.31.0` and `pipenv upgrade requests==2.31.0`; six's pylock entry, then `pipenv sync` in a new venv.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.5}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/base; mkdir -p "$d"
(cd "$W" && pe new --app demo --yes >/dev/null 2>&1 && mv demo/* demo/.gitignore "$d"/ && rmdir demo)
(cd "$d" && pe install six==1.16.0 requests==2.25.1 > "$d.make.log" 2>&1) || { echo "pipenv install failed"; tail -3 "$d.make.log"; exit 1; }
cd "$d"; git init -q .; grep -q '^.venv' .gitignore 2>/dev/null || printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
entry() { python3 -I - "$1" <<'PY'
import sys,re
t=open(sys.argv[1]+'/pylock.toml').read()
def blk(n):
    m=re.search(r'\[\[packages\]\]\nname = "%s"\n(.*?)(?=\n\[\[packages\]\]|\n\[tool|\Z)' % n, t, re.S); return m.group(1) if m else None
b=blk('six')
if b is None: s='six: absent'
else: s='six: %s keys=%s' % ('PIN' if ('.socket/' in b or '/patch/' in b) else 'upstream', ','.join(sorted(set(re.findall(r'^([a-z-]+) = ', b, re.M)))))
v=lambda n: (re.search(r'^version = "([^"]+)"', blk(n) or '', re.M) or [None,'-'])[1]
print(s, '| requests', v('requests'), 'urllib3', v('urllib3'), 'idna', v('idna'))
PY
}
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo upstream) || echo "not installed"; }
sp scan --mode $MODE --yes $API > "$d.scan.out" 2>&1; echo "== Pipenv $PV, pyproject.toml, $MODE: scan exit $?; $(entry .)"
$G add -A; $G commit -qm scanned
row() { local label=$1; shift; local c="$W/$(echo $label | tr ' =' '__')"; git clone -q "$d" "$c"
  ( cd "$c"; pe sync > "$c.sync.log" 2>&1; pe "$@" > "$c.cmd.log" 2>&1; code=$?
    mv .venv "$c.venv-used" 2>/dev/null; pe sync > "$c.sync2.log" 2>&1; s=$?
    echo "  pipenv $label: exit $code | $(entry .) | a new venv, pipenv sync: exit $s, six: $(six .) | pipenv said: $(grep -i -m2 'Also updating\|Also removing' "$c.cmd.log" | tr '\n' ' ')$(grep -i -m1 'error\|cannot\|refus' "$c.sync2.log" | cut -c1-160)" )
}
row "install requests==2.31.0" install requests==2.31.0
row "upgrade requests==2.31.0" upgrade requests==2.31.0
row "install certifi" install certifi
