#!/bin/bash
# MODE=hosted|vendored PV=<pipenv release> rows.sh <work> <cli> <port>: what Pipenv's own commands
# do to a pin AFTER a scan, per release. A Pipfile with six==1.16.0 (patched by ../pypi/pyapi.py) and
# idna==3.6; `pipenv lock`, `pipenv sync`, `scan --mode $MODE`. Then, each from a copy of that
# scanned project with its own venv: a Pipenv command, and after it the shape of six's lock entry
# (pin: it names the patch's wheel; upstream: it does not), what a new venv synced from the lock
# imports, `apply --check` and `vex`.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2026.20.3}; MODE=${MODE:-hosted}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
BASE=$W/base-$MODE-$PV-$$; mkdir -p "$BASE"; cd "$BASE"; git init -q .
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock >lock.log 2>&1 || { echo "lock failed"; tail -5 lock.log; exit 1; }
out=$(sp . scan --mode $MODE --yes); echo "[$MODE $PV] scan: exit=$? $(printf '%s' "$out" | grep -m1 -E 'Switched|Vendored|vendored' | cut -c1-120)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm scanned >/dev/null 2>&1
entry() { python3 - "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]+'/Pipfile.lock'))
e=d.get('default',{}).get('six')
if e is None: print('six: absent'); sys.exit()
src=e.get('file') or e.get('path') or ''
kind='PIN' if ('socket' in src or '/patch/' in src) else 'upstream'
print('six: %s keys=%s%s' % (kind, ','.join(sorted(e)), (' version='+e['version']) if 'version' in e else ''), '| idna:', d['default'].get('idna',{}).get('version'), '| names:', ','.join(sorted(d['default'])))
PY
}
six() { tail -1 "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40; }
echo "  scanned lock: $(entry .)"
n=0
row() { # row <label> <pipenv args...>
  n=$((n+1)); label=$1; shift; P=$W/r-$MODE-$PV-$$-$n; mkdir -p "$P"; cp Pipfile Pipfile.lock "$P/"; [ -d .socket ] && cp -r .socket "$P/"; [ -d .git ] && cp -r .git "$P/"
  (cd "$P" && pe sync >sync.log 2>&1)
  out=$(cd "$P" && pe "$@" 2>&1); code=$?; printf '%s\n' "$out" > "$P/cmd.log"
  chk=$(sp "$P" apply --check); cc=$?
  vout=$(sp "$P" vex --product pkg:generic/app@1 --output "$P/vex.json"); vc=$?
  st=$([ -f "$P/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']) or 'no statement')" "$P/vex.json" || echo 'no document')
  mv "$P/.venv" "$P/venv-used" 2>/dev/null; (cd "$P" && pe sync >sync2.log 2>&1); fresh=$(six "$P")
  printf '  %-26s exit=%s | %s | fresh venv: %-18s | check exit=%s vex exit=%s %s\n' "pipenv $label" "$code" "$(entry "$P")" "${fresh:-?}" "$cc" "$vc" "$st"
}
row "upgrade" upgrade
row "upgrade idna==3.7" upgrade idna==3.7
row "update idna" update idna
row "install idna==3.7" install idna==3.7
row "install certifi" install certifi
row "uninstall idna" uninstall idna
row "install (bare)" install
row "update --lock-only" update --lock-only
