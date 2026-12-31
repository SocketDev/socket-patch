#!/bin/bash
# usage: [PV=2027.0.0] rows.sh <new work dir> <cli> <port> <hosted|vendored|control> [policy]
# Pipenv's own lock audit, SBOM and artifact check before and after a pin, in a Pipfile project.
# idna 3.6 (live advisories) and six 1.16.0; `../pypi/pyapi.py <port> <log> <idna wheel> idna 3.6 idna/core.py`
# must be running (its patch claims a made-up advisory, so every advisory below is one the patch does not fix).
#   control   no scan: the user's own `file` URL for the untouched idna wheel on files.pythonhosted.org,
#             locked by Pipenv itself
# PREAUDIT=1 installs pip-audit into the project's virtualenv after each sync: releases before 2026.19 do
# not install it by themselves under PIPENV_YES with no terminal, and say "Vulnerability audit aborted", exit 1.
#   policy    the Pipfile carries `[pipenv.supply-chain] allow-source = ["https://pypi.org", "https://files.pythonhosted.org"]`
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; MODE=$4; POL=${5:-}; PV=${PV:-2027.0.0}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
pe() { uvx -q --python 3.12 --with 'pip-audit>=2.7.0' pipenv==$PV "$@"; }
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$BIN" "$@"; }
G="git -c user.name=t -c user.email=t@example.invalid"
IDNA_URL=https://files.pythonhosted.org/packages/c2/e7/a82b05cf63a603df6e68d59ae6a68bf5064484a0718ea5033660af4b54a9/idna-3.6-py3-none-any.whl
d=$W/proj; mkdir -p "$d"; cd "$d"
{ printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nidna = "==3.6"\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n'
  [ -n "$POL" ] && printf '\n[pipenv.supply-chain]\nallow-source = ["https://pypi.org", "https://files.pythonhosted.org"]\n'; } > Pipfile
pe lock > "$W/make.log" 2>&1 || { echo "pipenv lock failed"; tail -3 "$W/make.log"; exit 1; }
git init -q .; printf '.venv/\n' >> .gitignore; $G add -A; $G commit -qm base
ent() { python3 -c "
import json; x=json.load(open('Pipfile.lock'))['default'].get('idna') or {}
print('idna in Pipfile.lock: ' + ', '.join(k + ('=' + str(x[k])[:44] if k in ('version','file','path') else '') for k in sorted(x)))"; }
mark() { tail -1 .venv/lib/python*/site-packages/idna/core.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream; }
run() { # run <label> <pipenv args...>
  local label=$1; shift; local out rc; out=$(pe "$@" 2>&1 < /dev/null); rc=$?
  local names=no; printf '%s' "$out" | grep -q -i 'idna' && names=yes
  printf '    %-52s exit %s; names idna: %s; %s\n' "pipenv $*" "$rc" "$names" "$(printf '%s' "$out" | grep -i -E 'Cannot|Error|vulnerabilit|No known|not in the|violation|unverifiable|gap|missing|skipp' | grep -v -i 'Courtesy\|^$' | head -2 | tr -s ' ' | tr '\n' '|' | sed "s|$W|<W>|g; s|[0-9a-f]\{40,\}|<hex>|g" | cut -c1-330)"
  printf '%s\n' "$out" > "$W/last-$STAGE-$(echo "$*" | tr -c 'a-zA-Z0-9\n' '_' | cut -c1-60).log"
}
rows() { # rows <stage>
  STAGE=$1
  rm -rf .venv; pe sync > "$W/sync-$1.log" 2>&1; echo "  [$1] pipenv sync: exit $?; installed idna: $(mark); $(ent)"
  [ -n "${PREAUDIT:-}" ] && .venv/bin/python -m pip install -q 'pip-audit>=2.7.0' > "$W/preaudit-$1.log" 2>&1
  run "$1" audit --locked
  run "$1" audit --locked --require-hashes
  run "$1" audit --locked --lockfile Pipfile.lock
  run "$1" audit
  run "$1" sbom --output-file "$W/sbom-$1.json"
  python3 - "$W/sbom-$1.json" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('      sbom: none (%s)' % type(x).__name__); sys.exit()
for c in e.get('components',[]):
    if c.get('name')=='idna':
        refs=[r.get('url','')[:70] for r in c.get('externalReferences',[])]
        props={p['name'].split(':')[-1]:p['value'][:60] for p in c.get('properties',[])}
        print('      sbom idna: version=%r purl=%r refs=%s props=%s' % (c.get('version'), c.get('purl'), refs, props))
PY
  run "$1" sbom --strict --output-file "$W/sbom-strict-$1.json"
  run "$1" sbom --require-hashes --output-file "$W/sbom-rh-$1.json"
  mkdir -p "$W/wh-$1"; .venv/bin/python -m pip download -q --no-deps -d "$W/wh-$1" idna==3.6 six==1.16.0 > "$W/dl-$1.log" 2>&1
  run "$1" verify --artifacts "$W/wh-$1"
  run "$1" verify
}
echo "== Pipenv $PV, $MODE${POL:+, an allow-source policy}"
rows before
case $MODE in
  control) python3 - "$IDNA_URL" <<'PY'
import re,sys
t=open('Pipfile').read(); t=t.replace('idna = "==3.6"', 'idna = {file = "%s"}' % sys.argv[1]); open('Pipfile','w').write(t)
PY
     pe lock > "$W/relock.log" 2>&1; echo "  the user's own file URL, pipenv lock: exit $?";;
  *) sp scan --mode $MODE --yes --json $API > "$W/scan.json" 2> "$W/scan.err"; rc=$?
     echo "  scan --mode $MODE: exit $rc $(python3 -c "
import json,sys
e=json.load(open(sys.argv[1])); print(e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings:', [w.get('code') for w in (e.get('warnings') or [])])" "$W/scan.json" 2>&1 | cut -c1-300); changed: $(git status --short | tr '\n' ' ')"
     echo "     lines of the scan output that say audit, sbom or allow-source: $(cat "$W/scan.json" "$W/scan.err" | grep -c -i 'audit\|sbom\|allow-source')";;
esac
$G add -A; $G commit -qm pinned --allow-empty
rows after
