#!/bin/bash
# MODE=hosted|vendored PV=<pipenv release> rows.sh <work> <cli> <port>
# A pin in a section the user does NOT name, after an upgrade in [packages] that moves a dependency both sections hold.
# Pipfile: [packages] requests==2.25.1 (idna 2.x); [dev-packages] six==1.16.0 (patched by ../pypi/pyapi.py) and idna.
# `pipenv lock`, `pipenv sync --dev`, `scan --mode $MODE`. Then, each on a copy with a venv of its own:
# `upgrade requests==2.31.0` (default's idna moves to 3.x), `install requests==2.31.0`, `update requests` (Pipfile
# edited first), and the control `upgrade certifi` (nothing shared moves).
# After each: develop's six entry, idna in both sections, what a new venv synced with --dev imports, `apply --check`, `vex`.
# No `rm -rf`: each run makes directories of its own under <work>.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2027.0.7}; MODE=${MODE:-hosted}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
BASE=$W/base-$MODE-$PV-$$; mkdir -p "$BASE"; cd "$BASE"; git init -q .
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nrequests = "==2.25.1"\n\n[dev-packages]\nsix = "==1.16.0"\nidna = "*"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock >lock.log 2>&1 || { echo "lock failed"; tail -5 lock.log; exit 1; }
pe sync --dev >sync.log 2>&1 || { echo "sync failed"; tail -5 sync.log; exit 1; }
out=$(sp . scan --mode $MODE --yes); echo "[$MODE $PV] scan: exit=$? $(printf '%s' "$out" | grep -m1 -E 'Switched|Vendored [0-9]|Patched' | cut -c1-120)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm scanned >/dev/null 2>&1
entry() { python3 -I - "$1" <<'PY'
import json,sys
l=json.load(open(sys.argv[1]+'/Pipfile.lock'))
d=l.get('default',{}); dev=l.get('develop',{})
e=dev.get('six')
v=lambda s,n: (s.get(n) or {}).get('version','-')
if e is None: s='develop six: absent'
else:
    src=e.get('file') or e.get('path') or ''
    s='develop six: %s keys=%s%s' % ('PIN' if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), (' version='+e['version']) if 'version' in e else '')
print(s, '| default requests', v(d,'requests'), 'idna', v(d,'idna'), '| develop idna', v(dev,'idna'), '| default six:', 'present' if 'six' in d else 'absent')
PY
}
six() { tail -1 "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40; }
echo "  scanned lock: $(entry .)"
n=0
row() { # row <label> <pipfile-edit|-> <pipenv args...>
  n=$((n+1)); label=$1; edit=$2; shift 2; P=$W/r-$MODE-$PV-$$-$n; mkdir -p "$P"; cp Pipfile Pipfile.lock "$P/"; [ -d .socket ] && cp -r .socket "$P/"; [ -d .git ] && cp -r .git "$P/"
  (cd "$P" && pe sync --dev >sync.log 2>&1)
  [ "$edit" != - ] && sed -i "$edit" "$P/Pipfile"
  out=$(cd "$P" && pe "$@" 2>&1); code=$?; printf '%s\n' "$out" > "$P/cmd.log"
  said=$(grep -i -m3 'Also updating\|Also removing\|Trying to keep\|Upgrading\|six' "$P/cmd.log" | tr '\n' ' ' | cut -c1-220)
  chk=$(sp "$P" apply --check); cc=$?
  vout=$(sp "$P" vex --product pkg:generic/app@1 --output "$P/vex.json"); vc=$?
  st=$([ -f "$P/vex.json" ] && python3 -I -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']) or 'no statement')" "$P/vex.json" || echo 'no document')
  mv "$P/.venv" "$P/venv-used" 2>/dev/null; (cd "$P" && pe sync --dev >sync2.log 2>&1); fresh=$(six "$P")
  printf '  %-34s exit=%s | %s | fresh venv: %-18s | check exit=%s vex exit=%s %s | pipenv said: %s\n' "pipenv $label" "$code" "$(entry "$P")" "${fresh:-?}" "$cc" "$vc" "$st" "${said:--}"
}
row "upgrade requests==2.31.0" - upgrade requests==2.31.0
row "install requests==2.31.0" - install requests==2.31.0
row "update requests (Pipfile 2.31.0)" 's/^requests = .*/requests = "==2.31.0"/' update requests
row "upgrade certifi (control)" - upgrade certifi
