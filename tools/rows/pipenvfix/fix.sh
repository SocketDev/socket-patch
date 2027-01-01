#!/bin/bash
# usage: [PV=2027.0.1] fix.sh <new work dir> <cli> <port> <hosted|vendored|none>
# `pipenv audit --locked --fix` (it re-locks a candidate and writes it when the candidate audits clean)
# and `pipenv audit --fix` (pip-audit's own fix, in the virtualenv) over a lock the scan pinned.
# A Pipfile with idna 3.6 (four live advisories; the stand-in's patch claims none of them) and six;
# `../pypi/pyapi.py <port> <log> <idna 3.6 wheel> idna 3.6 idna/core.py` running. `none`: no scan.
# After each command: its exit, what it wrote (`git status`), idna's lock entry, what is installed.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; PV=${PV:-2027.0.1}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
d=$W/proj; mkdir -p "$d"; cd "$d"
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nidna = "==3.6"\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile
pe lock > "$W/make.log" 2>&1 || { echo "pipenv lock failed"; exit 1; }
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
echo "== Pipenv $PV, $MODE, idna 3.6 and six 1.16.0"
if [ "$MODE" != none ]; then
  sp scan --mode $MODE --yes $API > "$W/scan.out" 2> "$W/scan.err"; echo "  scan --mode $MODE: exit $?; $(grep -E 'Switched|Vendored' "$W/scan.out" | head -1 | cut -c1-120)"
  $G add -A; $G commit -qm pinned
fi
entry() { python3 - <<'PY'
import json
e=json.load(open('Pipfile.lock')).get('default',{}).get('idna')
if e is None: print('idna: absent')
else:
    src=e.get('file') or e.get('path') or ''
    print('idna:', 'PIN' if ('socket' in src or '/patch/' in src) else 'upstream', e.get('version',''), 'keys='+','.join(sorted(e)))
PY
}
inst() { f=$(ls .venv/lib/python*/site-packages/idna/core.py 2>/dev/null); [ -n "$f" ] || { echo "not installed"; return; }; v=$(ls -d .venv/lib/python*/site-packages/idna-*.dist-info | sed 's/.*idna-\(.*\)\.dist-info/\1/'); tail -1 $f | grep -q socket-patched && echo "$v patched" || echo "$v upstream"; }
row() { # row <label> <pipenv args...>
  local label=$1; shift; local c="$W/clone-$label"; git clone -q "$d" "$c"; ( cd "$c"; pe sync > "$W/sync-$label.log" 2>&1
    pe "$@" > "$W/cmd-$label.log" 2>&1 < /dev/null; code=$?
    echo "  pipenv $*: exit $code | wrote: $(git status --short | tr '\n' ' ') | $(entry) | installed: $(inst)"
    grep -v '^$' "$W/cmd-$label.log" | grep -i -E 'Cannot|No known|Found|Error|Re-lock|Updated|Candidate|Dry run|fix|->' | head -4 | tr -s ' ' | cut -c1-230 | sed 's/^/      /'
    if [ "$MODE" != none ]; then
      v=$(sp vex --product pkg:generic/app@1 --output "$W/vex-$label.json" $API 2>&1); vc=$?
      st=$([ -f "$W/vex-$label.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']) or 'no statement')" "$W/vex-$label.json" || echo 'no document')
      echo "      vex: exit $vc, $st"
    fi ); }
row locked-fix audit --locked --fix
row locked-fix-dry audit --locked --fix --dry-run
row env-fix audit --fix
row env-fix-dry audit --fix --dry-run
