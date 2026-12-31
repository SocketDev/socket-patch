#!/bin/bash
# usage: [PV=2027.0.0] deploy.sh <work dir> <cli> <port> <hosted|vendored> <direct|transitive|dev|ranged|both>
# `pipenv install --deploy` in a Pipfile project before and after a pin, and after the undo. The contract's
# sentence: "`_meta` … and the Pipfile itself are never touched, so `pipenv install --deploy`/`sync`/`verify`
# keep passing" (CLI_CONTRACT.md, the Pipenv hosted redirect).
#   direct      the Pipfile names six ("==1.16.0"); the API on <port> serves six 1.16.0
#   ranged      the Pipfile names six (">=1.16,<1.17")
#   dev         the Pipfile names six under [dev-packages]; `install --deploy --dev`
#   transitive  the Pipfile names python-dateutil alone; six 1.17.0 comes with it: start a second
#               `../pypi/pyapi.py <port> <log> <six 1.17.0 wheel> six 1.17.0 six.py` and pass its port
#   both        `direct` with `[pipenv] lock_format = "both"`: a pylock.toml beside the Pipfile.lock
# PEPATH=<dir> puts a directory that holds `pipenv` first on the scan's PATH (the scan asks `pipenv --version`).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; ROW=$5; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env PATH="${PEPATH:+$PEPATH:}$PATH" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
HEAD='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n'; TAIL='\n[requires]\npython_version = "3.12"\n'; DEV=
case $ROW in
  direct) BODY='[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n';;
  ranged) BODY='[packages]\nsix = ">=1.16,<1.17"\nidna = "==3.6"\n\n[dev-packages]\n';;
  dev) BODY='[packages]\nidna = "==3.6"\n\n[dev-packages]\nsix = "==1.16.0"\n'; DEV=--dev;;
  transitive) BODY='[packages]\npython-dateutil = "==2.9.0.post0"\n\n[dev-packages]\n';;
  both) BODY='[packages]\nsix = "==1.16.0"\nidna = "==3.6"\n\n[dev-packages]\n'; TAIL="$TAIL"'\n[pipenv]\nlock_format = "both"\n';;
esac
six() { f=$(ls "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | head -1); [ -n "$f" ] && (tail -1 "$f" | grep -q socket-patched && echo patched || echo unpatched) || echo "not installed"; }
ent() { python3 -c "
import json; e=json.load(open('Pipfile.lock')); x=e['default'].get('six') or e['develop'].get('six') or {}
print('six in Pipfile.lock: keys=' + ','.join(sorted(x)))"; }
summ() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})" "$1"; }
d=$W/$ROW-$MODE; rm -rf "$d" "$d"-* "$d".*; mkdir -p "$d"; cd "$d"
printf "$HEAD$BODY$TAIL" > Pipfile; pe lock $DEV > "$d.make.log" 2>&1 || { echo "pipenv lock failed"; tail -3 "$d.make.log"; exit 1; }
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base; git tag base
try() { # label
  local c="$d-$1"; rm -rf "$c"; git clone -q "$d" "$c"
  ( cd "$c"; pe install --deploy $DEV > "$c.deploy.log" 2>&1; echo "    fresh clone, pipenv install --deploy $DEV: exit $?; six: $(six .); $(grep -m1 -i 'cannot deploy\|out of date' "$c.deploy.log" | cut -c1-160)"
    rm -rf .venv; pe sync $DEV > "$c.sync.log" 2>&1; echo "    fresh clone, pipenv sync $DEV: exit $?; six: $(six .)"
    pe verify > "$c.verify.log" 2>&1; echo "    pipenv verify: exit $? $(tail -1 "$c.verify.log" | cut -c1-100)" )
}
echo "== Pipenv $PV, $MODE, $ROW: $(grep -n 'six\|dateutil' Pipfile | tr '\n' ' '); $(ent)"
echo "  before the scan:"; try before
sp scan --mode $MODE --yes --json $API > "$d.scan.json" 2> "$d.scan.err"; echo "  scan --mode $MODE: exit $? $(summ "$d.scan.json"); changed: $(git status --short | tr '\n' ' '); $(ent)"
python3 -c "
import json,sys
e=json.load(open(sys.argv[1]))
for w in (e.get('warnings') or []): print('     warning', w.get('code'), '|', (w.get('detail') or '')[:200])" "$d.scan.json" 2>/dev/null
grep -c -i 'deploy' "$d.scan.json" "$d.scan.err" | tr '\n' ' ' | sed 's/^/     lines of the scan output that say "deploy": /'; echo
$G add -A; $G commit -qm scanned --allow-empty
echo "  after the scan:"; try after
if [ $MODE = vendored ]; then sp vendor --revert --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; else sp rollback --yes --json $API > "$d.undo.json" 2> "$d.undo.err"; fi; echo "  the undo: exit $? $(summ "$d.undo.json"); $(ent)"
$G add -A; $G commit -qm undone --allow-empty
echo "  after the undo:"; try undone
