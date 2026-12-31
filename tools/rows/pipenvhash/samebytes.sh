#!/bin/bash
# usage: samebytes.sh <work dir> <cli> <tools/rows dir> <port> <pipenv version>
# After row.sh <...> vendored for that Pipenv: the patch service now serves OTHER bytes for the same patch
# uuid (PYAPI_MARKER). Per step, on a fresh clone of the scanned commit: the command, whether the committed
# wheel's sha256 is still the one Pipfile.lock records, `vendor --check`, and `pipenv install --deploy`
# into a new venv (Pipenv 2026.14.4 and later check a local archive's locked hash). MARKER=<text> is the other
# bytes; without it the service serves the same bytes again (the control).
set -u
W=$(cd "$1" && pwd); BIN=$2; ROWS=$3; PORT=$4; PV=$5
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1
PYV=${PYV:-3.12}; pe() { uvx -q --python $PYV pipenv==$PV "$@"; }
WHEEL=six-1.16.0-py2.py3-none-any.whl
src="$W/app-$PV-vendored"
(cd "$src" && printf '.venv/\n*.log\n*.err\nscan.json\nexport*.txt\n' > .gitignore && git add -A && git -c user.email=a@b.c -c user.name=a commit -qm scanned 2>/dev/null)
env ${MARKER:+PYAPI_MARKER="$MARKER"} python3 "$ROWS/pypi/pyapi.py" $PORT "$W/api2.log" "$W/$WHEEL" six 1.16.0 six.py > "$W/api2.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o GIT_CEILING_DIRECTORIES="$W" "$BIN" "$@" --cwd "$p"; }
js() { python3 -c "
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print('not json:', open(sys.argv[1]).read()[:160].replace(chr(10),' | ')); sys.exit()
acts={}
for e in d.get('events',[]): acts[e['action']]=acts.get(e['action'],0)+1
codes=sorted({e.get('errorCode') or '' for e in d.get('events',[])}-{''})
print(d.get('status'), acts, ('error='+(d.get('error') or {}).get('code','')) if d.get('error') else '', codes)" "$1"; }
state() { python3 - "$1" <<'PY'
import json,sys,hashlib,glob,os
d=sys.argv[1]; l=json.load(open(os.path.join(d,'Pipfile.lock')))['default']['six']
ws=glob.glob(os.path.join(d,'.socket/vendor/pypi/*/*.whl'))
h=('sha256:'+hashlib.sha256(open(ws[0],'rb').read()).hexdigest()) if ws else None
print('lock six:', (l.get('file') or l.get('version')), '| wheel', 'absent' if not ws else ('matches the lock hash' if [h]==l.get('hashes') else 'DOES NOT match the lock hash (%s vs %s)' % (h[7:19], [x[7:19] for x in l.get('hashes',[])])))
PY
}
step() { # label, then the commands as a function name
  local label=$1 fn=$2 c="$W/same-$2"; rm -rf "$c"; git clone -q "$src" "$c"; cd "$c"
  echo "== $label"; $fn "$c"
  echo "   $(state "$c")"
  sp "$c" vendor --check --json > "$c.check.json" 2>/dev/null; echo "   vendor --check: exit $? $(js "$c.check.json")"
  rm -rf .venv; pe install --deploy > deploy.log 2>&1; code=$?
  echo "   pipenv install --deploy, new venv: exit $code $(grep -m1 -i 'DO NOT MATCH\|error' deploy.log | cut -c1-120) | six.py ends: $(tail -c 34 .venv/lib/python*/site-packages/six.py 2>/dev/null | tr '\n' ' ')"
  git status --short | sed 's/^/   git: /' | head -6
}
control() { :; }
rescan() { sp "$1" scan --mode vendored --yes --json > "$1.cmd.json" 2>/dev/null; echo "   scan --mode vendored again: exit $? $(js "$1.cmd.json")"; }
lostwheel_scan() { rm -f "$1"/.socket/vendor/pypi/*/*.whl; sp "$1" scan --mode vendored --yes --json > "$1.cmd.json" 2>/dev/null; echo "   the wheel deleted, scan --mode vendored: exit $? $(js "$1.cmd.json")"; }
lostwheel_repair() { rm -f "$1"/.socket/vendor/pypi/*/*.whl; sp "$1" repair --yes --json > "$1.cmd.json" 2>/dev/null; echo "   the wheel deleted, repair: exit $? $(js "$1.cmd.json")"; }
lostwheel_vendor() { rm -f "$1"/.socket/vendor/pypi/*/*.whl; sp "$1" vendor --yes --json > "$1.cmd.json" 2>/dev/null; echo "   the wheel deleted, vendor: exit $? $(js "$1.cmd.json")"; }
force() { sp "$1" scan --mode vendored --force --yes --json > "$1.cmd.json" 2>/dev/null; echo "   scan --mode vendored --force: exit $? $(js "$1.cmd.json")"; }
step "control: the commit as scanned" control
step "a second scan" rescan
step "the committed wheel lost, then a scan" lostwheel_scan
step "the committed wheel lost, then repair" lostwheel_repair
step "the committed wheel lost, then vendor" lostwheel_vendor
