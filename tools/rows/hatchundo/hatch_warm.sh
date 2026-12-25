#!/bin/bash
# usage: hatch_warm.sh <label> <hosted|vendored> [rollback|revert|remove]
#   env: HATCHBIN (a dir holding `hatch`, put first on PATH), INSTALLER (pip|uv|unset: Hatch's default),
#        PORT (8473), DECL (project|env: where six is declared)
# A Hatch project: the environment, the scan, `hatch run` over the environment that holds the upstream
# build, the scan's remedy, the undo, `hatch run` over the environment that holds the patched build,
# then `hatch env remove default`.
S=${ROWS_HOME:?}; label=$1; mode=$2; undo=${3:-rollback}; PORT=${PORT:-8473}; DECL=${DECL:-project}
w=$S/hatch/$label-$mode-$undo; rm -rf $w; mkdir -p $w/proj/app $w/data; cd $w/proj; : > app/__init__.py
[ -n "$HATCHBIN" ] && export PATH="$HATCHBIN:$PATH"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 HATCH_DATA_DIR=$w/data HATCH_CACHE_DIR=$w/cache HATCH_INTERACTIVE=0 PIP_DISABLE_PIP_VERSION_CHECK=1
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
if [ "$DECL" = env ]; then deps='[]'; envdeps='dependencies = ["six==1.16.0", "idna==3.7"]'; else deps='["six==1.16.0", "idna==3.7"]'; envdeps=''; fi
{ printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = %s\n\n' "$deps"
  printf '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n\n[tool.hatch.build.targets.wheel]\npackages = ["app"]\n\n[tool.hatch.envs.default]\n'
  [ -n "$INSTALLER" ] && printf 'installer = "%s"\n' "$INSTALLER"; [ -n "$envdeps" ] && printf '%s\n' "$envdeps"; } > pyproject.toml
git init -q . 2>/dev/null
Q='import six; s=open(six.__file__).read(); print("six: "+("PATCHED" if "socket-patched" in s else "upstream"))'
six() { local tag=$1; hatch run python -c "$Q" > $w/$tag.log 2>&1; echo "  $tag: exit $? $(grep -v '^$' $w/$tag.log | tail -1 | cut -c1-160)"
  local d=$(find $w/data -name 'six-1.16.0.dist-info' -type d 2>/dev/null | head -1); [ -n "$d" ] && [ -f "$d/direct_url.json" ] && echo "    direct_url.json: $(cut -c1-${DUW:-90} $d/direct_url.json)"; }
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('  not json',x, open('$1').read()[:300]); sys.exit()
print('  status',e.get('status'),'summary',{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)})
for ev in e.get('events',[]):
    if ev.get('errorCode') and ev.get('errorCode')!='vendor_prebuilt_downloaded': print('   ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('reason') or ev.get('error') or '')[:${DETAIL:-420}])
for wv in e.get('warnings',[]): print('    W',wv.get('code'),(wv.get('detail') or '')[:${DETAIL:-420}])
"; }
hatch env create > $w/create.log 2>&1 || { echo "env create failed: $(tail -3 $w/create.log)"; exit 1; }
cp pyproject.toml $w/pyproject.orig
echo "== $label $(hatch --version) installer=${INSTALLER:-default} decl=$DECL $mode"
six run-before-scan
$SP scan --mode $mode --yes --json $API > $w/scan.json 2> $w/scan.err; echo "  scan exit $?"; summ $w/scan.json
diff $w/pyproject.orig pyproject.toml | grep '^[<>]' | sed 's/^/    | /' | cut -c1-210
six run-after-scan
six run-after-scan-again
echo "  -- the scan's remedy: hatch env remove default"
hatch env remove default > $w/remove1.log 2>&1; echo "  env remove: exit $?"
six run-on-new-env
echo "== undo: $undo"
case $undo in
  rollback) $SP rollback --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
  revert)   $SP vendor --revert --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
  remove)   $SP remove pkg:pypi/six@1.16.0 --yes --json $API > $w/undo.json 2> $w/undo.err; rc=$?;;
  plain)    $SP rollback --yes $API > $w/undo.txt 2>&1; rc=$?; sed 's/^/    /' $w/undo.txt | cut -c1-400;;
esac; echo "  exit $rc"; [ $undo = plain ] || summ $w/undo.json
cmp -s pyproject.toml $w/pyproject.orig && echo "  pyproject.toml: byte for byte" || { echo "  pyproject.toml: DIFFERS"; diff $w/pyproject.orig pyproject.toml | head -8; }
six run-after-undo
six run-after-undo-again
$SP list --json $API > $w/list.json 2>&1; echo "  list: exit $? $(python3 -c "import json;e=json.load(open('$w/list.json'));print('patches',len(e.get('patches',[])))" 2>&1 | tail -1)"
echo "  -- hatch env remove default"
hatch env remove default > $w/remove2.log 2>&1; echo "  env remove: exit $?"
six run-on-recreated-env
