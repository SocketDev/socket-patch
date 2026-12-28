#!/bin/bash
# rows.sh <work-dir> <cli> <pip|uv> [native|legacy]: two distributions that share one top-level
# directory, installed by the real tool into a project venv, an agent record for one file of the
# first staged by ../stage.py, then `apply --offline`, what Python imports from each, `apply
# --check`, `vex`, `list`, the sibling uninstalled and installed again, `rollback`, and the
# site-packages tree against the install.
#   native: jaraco.functools and jaraco.classes (PEP 420, no __init__.py in jaraco/)
#   legacy: zope.event 4.6 and zope.deprecation 4.4.0 (pkg_resources style: a *-nspkg.pth each)
# PURLNAME=<name> keys the record by another spelling of the first distribution (default: PEP 503).
# No patch service; the registry is needed for the installs.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; TOOL=$3; KIND=${4:-native}; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 UV_CACHE_DIR=$W/uvcache PIP_DISABLE_PIP_VERSION_CHECK=1
unset VIRTUAL_ENV
case $KIND in
  native) A=jaraco.functools; AV=4.1.0; B=jaraco.classes; BV=3.4.0; FILE=jaraco/functools/__init__.py; MODA=jaraco.functools; MODB=jaraco.classes;;
  legacy) A=zope.event; AV=4.6; B=zope.deprecation; BV=4.4.0; FILE=zope/event/__init__.py; MODA=zope.event; MODB=zope.deprecation;;
esac
NORM=${PURLNAME:-$(echo $A | tr "._" "--" | tr A-Z a-z)}
mkdir -p $W/proj && cd $W/proj && git init -q . && printf '.venv/\n' > .gitignore && printf '%s==%s\n%s==%s\n' $A $AV $B $BV > requirements.txt
if [ $TOOL = uv ]; then uv venv -q --python 3.12 .venv && uv pip install -q --python .venv/bin/python -r requirements.txt; else python3.12 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; fi
echo "== $TOOL, $KIND: $A==$AV and $B==$BV; install exit $?"
SP=$(.venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
tree() { (cd $SP && find . -type f -not -name '*.pyc' -not -path './pip*' -not -path './setuptools*' -not -path './_distutils_hack/*' -not -path './pkg_resources/*' | sort | xargs sha256sum | sha256sum | cut -c1-16); }
imp() { echo "    imports: $MODA: $(.venv/bin/python -c "import $MODA as m; print(getattr(m, 'SOCKET_PATCHED', 'upstream code'))" 2>&1 | tail -1); $MODB: $(.venv/bin/python -c "import $MODB as m; print('ok')" 2>&1 | tail -1)"; }
step() { echo "  \$ socket-patch $*"; ("$BIN" "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"); python3 - $W/o.txt <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-600:].replace('\n','\n    ')); sys.exit()
if 'statements' in e: print('    vex:', [(s.get('status'), s.get('justification'), [p.get('@id') for p in s.get('products',[])][:2]) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:400]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
P
grep -v '^$' $W/e.txt | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
T0=$(tree); echo "  site-packages: $(cd $SP && ls -d ${A%%.*}* *nspkg.pth 2>/dev/null | tr '\n' ' '); ${A%%.*}/: $(ls $SP/${A%%.*} | tr '\n' ' ')"; imp
python3 $HERE/../stage.py $W/proj "eeeeeeee-0000-4000-8000-0000000000e1=pkg:pypi/$NORM@$AV=$FILE=$SP/$FILE=\nSOCKET_PATCHED = \"patched code\"\n" | sed 's/^/  staged: /'
step apply --offline --json; imp
step apply --check --json
step vex --product pkg:generic/app@1 -O -
step list --json
grep -n "$FILE" $SP/$(ls $SP | grep -i "^${A//./[._-]}-.*dist-info$" | head -1)/RECORD | head -2 | cut -c1-160 | sed 's/^/    RECORD: /'
if [ $TOOL = uv ]; then uv pip uninstall -q --python .venv/bin/python $B; uv pip install -q --python .venv/bin/python $B==$BV; else .venv/bin/pip uninstall -q -y $B; .venv/bin/pip install -q $B==$BV; fi; echo "  the sibling $B uninstalled and installed again: exit $?"; imp
step apply --check --json
step rollback --offline --yes --json; imp
echo "  site-packages after the undo against the install: $([ "$(tree)" = "$T0" ] && echo identical || echo DIFFERENT)"
