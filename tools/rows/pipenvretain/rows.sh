#!/bin/bash
# MODE=hosted|vendored PV=<pipenv release> [SHAPE=direct|transitive] rows.sh <work> <cli> <port>
# An upgrade of ANOTHER package that moves that package's own dependencies, after a scan.
# A Pipfile with six==1.16.0 (patched by ../pypi/pyapi.py) and requests==2.25.1 (urllib3 1.26.x, idna 2.x,
# chardet); `pipenv lock`, `pipenv sync`, `scan --mode $MODE`. Then, each on a copy with a venv of its own:
# `upgrade requests==2.31.0`, `install requests==2.31.0`, `update requests` (the Pipfile edited to 2.31.0 first),
# and the control `upgrade certifi` (a dependency that does not move).
# After each: six's lock entry, what a new venv synced from the lock imports, `apply --check`, `vex`,
# and Pipenv's own words about what else it changed.
# SHAPE=transitive: six is not in the Pipfile; python-dateutil==2.8.2 brings it, and its lock entry is swapped for
# the one Pipenv writes for six==1.16.0 (a lock made while 1.16.0 was the newest), so the lock holds six 1.16.0.
# No `rm -rf`: each run makes directories of its own under <work>.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2027.0.5}; MODE=${MODE:-hosted}; SHAPE=${SHAPE:-direct}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
BASE=$W/base-$SHAPE-$MODE-$PV-$$; mkdir -p "$BASE"; cd "$BASE"; git init -q .
if [ $SHAPE = direct ]; then
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nrequests = "==2.25.1"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
else
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\npython-dateutil = "==2.8.2"\nrequests = "==2.25.1"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
fi
pe lock >lock.log 2>&1 || { echo "lock failed"; tail -5 lock.log; exit 1; }
if [ $SHAPE = transitive ]; then
  # The lock a project made while six 1.16.0 was the newest: six's entry swapped for the one Pipenv writes for ==1.16.0.
  mkdir -p "$BASE.six116"; ( cd "$BASE.six116"; printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > Pipfile; pe lock >lock.log 2>&1 )
  python3 -I - "$BASE/Pipfile.lock" "$BASE.six116/Pipfile.lock" <<'PY'
import json,sys
a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2]))
old=a['default']['six']; new=dict(b['default']['six'])
if 'markers' in old: new['markers']=old['markers']
a['default']['six']=new
json.dump(a, open(sys.argv[1],'w'), indent=4, sort_keys=True); open(sys.argv[1],'a').write('\n')
PY
fi
pe sync >sync.log 2>&1 || { echo "sync failed"; tail -5 sync.log; exit 1; }
out=$(sp . scan --mode $MODE --yes); echo "[$SHAPE $MODE $PV] scan: exit=$? $(printf '%s' "$out" | grep -m1 -E 'Switched|Vendored [0-9]|Patched' | cut -c1-120)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm scanned >/dev/null 2>&1
entry() { python3 -I - "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]+'/Pipfile.lock'))['default']
e=d.get('six')
v=lambda n: (d.get(n) or {}).get('version','-')
if e is None: s='six: absent'
else:
    src=e.get('file') or e.get('path') or ''
    s='six: %s keys=%s%s' % ('PIN' if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), (' version='+e['version']) if 'version' in e else '')
print(s, '| requests', v('requests'), 'urllib3', v('urllib3'), 'idna', v('idna'), 'chardet', v('chardet'))
PY
}
six() { tail -1 "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40; }
echo "  scanned lock: $(entry .)"
n=0
row() { # row <label> <pipfile-edit|-> <pipenv args...>
  n=$((n+1)); label=$1; edit=$2; shift 2; P=$W/r-$SHAPE-$MODE-$PV-$$-$n; mkdir -p "$P"; cp Pipfile Pipfile.lock "$P/"; [ -d .socket ] && cp -r .socket "$P/"; [ -d .git ] && cp -r .git "$P/"
  (cd "$P" && pe sync >sync.log 2>&1)
  [ "$edit" != - ] && sed -i "$edit" "$P/Pipfile"
  out=$(cd "$P" && pe "$@" 2>&1); code=$?; printf '%s\n' "$out" > "$P/cmd.log"
  said=$(grep -i -m2 'Also updating\|Also removing\|Trying to keep\|six' "$P/cmd.log" | tr '\n' ' ' | cut -c1-200)
  chk=$(sp "$P" apply --check); cc=$?
  vout=$(sp "$P" vex --product pkg:generic/app@1 --output "$P/vex.json"); vc=$?
  st=$([ -f "$P/vex.json" ] && python3 -I -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']) or 'no statement')" "$P/vex.json" || echo 'no document')
  mv "$P/.venv" "$P/venv-used" 2>/dev/null; (cd "$P" && pe sync >sync2.log 2>&1); fresh=$(six "$P")
  printf '  %-30s exit=%s | %s | fresh venv: %-18s | check exit=%s vex exit=%s %s | pipenv said: %s\n' "pipenv $label" "$code" "$(entry "$P")" "${fresh:-?}" "$cc" "$vc" "$st" "${said:--}"
}
row "upgrade requests==2.31.0" - upgrade requests==2.31.0
row "install requests==2.31.0" - install requests==2.31.0
row "update requests (Pipfile 2.31.0)" 's/^requests = .*/requests = "==2.31.0"/' update requests
row "upgrade certifi (control)" - upgrade certifi
