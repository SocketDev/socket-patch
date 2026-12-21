#!/bin/bash
# pylockrow.sh <scratch> <pipenv-version> <hosted|vendored>: a Pipenv `use_pylock = true` project locked by
# that release (p-<version>: Pipfile, Pipfile.lock, pylock.toml), through the scan, three fresh installs
# (pipenv --deploy, pip -r pylock.toml, uv pip -r pylock.toml), vex and the undo. Needs pyapi.py on 8473.
S=$1; v=$2; MODE=$3; SP=$S/work/sp-main; PORT=8473; TR=/home/user/socket-patch/target/tmp/pypi-pm-tools
UV=${UVBIN:-$S/work/pl/uvs/0.13.5/bin/uv}
seed=$([ $v = 2026.8.0 ] && echo setuptools==69.5.1 || echo setuptools==84.2.1)
mkdir -p $S/work/pl/shim-$v; ln -sf $TR/pipenv-$v/bin/pipenv $S/work/pl/shim-$v/pipenv
export PATH=$S/work/pl/shim-$v:$PATH SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
export PIPENV_VENV_IN_PROJECT=1 PIPENV_PYTHON=$TR/pipenv-$v/bin/python PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 WORKON_HOME=$S/work/pl/workon PIPENV_CACHE_DIR=$TR/pipenv-cache
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
w=$S/work/pl/run-$v-$MODE; rm -rf $w; mkdir -p $w/proj $w/orig; for f in Pipfile Pipfile.lock pylock.toml; do cp $S/work/pl/${PROJ:-p}-$v/$f $w/proj/; cp $S/work/pl/${PROJ:-p}-$v/$f $w/orig/; done; cd $w/proj
summ() { python3 -c "
import json,sys
try: e=json.load(open('$1'))
except Exception as x: print('    not json:', open('$1').read()[:300].replace(chr(10),' | ')); sys.exit()
print('    status',e.get('status'),{k:v for k,v in (e.get('summary') or {}).items() if v not in (0,[],None)}, 'warnings', sorted({w_.get('code') for w_ in e.get('warnings',[])}))
for ev in e.get('events',[]):
    if ev.get('errorCode') or ev.get('action') in ('failed','skipped'): print('     ',ev.get('action'),ev.get('purl'),ev.get('errorCode'),(ev.get('error') or ev.get('reason') or '')[:260].replace('$S','<S>'))
"; }
six() { $1 -c 'import six,sys; s=open(six.__file__).read(); print("PATCHED" if "socket-patched" in s else "unpatched")' 2>/dev/null || echo "NOT INSTALLED"; }
changed() { for f in Pipfile Pipfile.lock pylock.toml; do cmp -s $1/$f $2/$f || printf '%s ' $f; done; }
fresh() { # fresh <name>: three installs of the committed state
  for how in pipenv pip uv; do f=$w/$1-$how; rm -rf $f; mkdir -p $f; tar cf - --exclude=.venv . | (cd $f && tar xf -); (cd $f
    case $how in
      pipenv) $UV venv -q .venv --python $TR/pipenv-$v/bin/python; $UV pip install -q --python .venv/bin/python pip==24.0 $seed; pipenv install --deploy --python $TR/pipenv-$v/bin/python > ../$1-$how.log 2>&1 ;;
      pip) $UV venv -q .venv --python $TR/pipenv-$v/bin/python; $UV pip install -q --python .venv/bin/python pip==26.2.2; .venv/bin/python -m pip install -r pylock.toml > ../$1-$how.log 2>&1 ;;
      uv) $UV venv -q .venv --python $TR/pipenv-$v/bin/python; $UV pip install --python .venv/bin/python -r pylock.toml > ../$1-$how.log 2>&1 ;;
    esac; code=$?
    echo "  [$1] $how: exit $code  six: $(six .venv/bin/python)  files the install changed: [$(changed $w/proj .)] $(grep -m1 -i '^error\|ERROR:' ../$1-$how.log | cut -c1-200)"); done; }
echo "== pipenv $v, $MODE (uv $($UV --version | cut -d' ' -f2))"
$SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo " scan: exit $?  changed: [$(changed $w/orig .)]"; summ $w/s1.json
fresh f1
$SP vex --product pkg:pypi/demo@1.0.0 $API > $w/vex.json 2>$w/vex.err; echo " vex: exit $? $(python3 -c "
import json
try:
    v=json.load(open('$w/vex.json')); print(len(v.get('statements',[])),'statements', sorted({s.get('status') for s in v.get('statements',[])}))
except Exception as x: print('no document')") $(grep -v 'api-token\|Got: tok' $w/vex.err | head -2 | cut -c1-240 | tr '\n' ' ')"
if [ $MODE = vendored ]; then $SP vendor --revert --yes --json $API > $w/u.json 2>$w/u.err; else $SP rollback --yes --json $API > $w/u.json 2>$w/u.err; fi; echo " undo: exit $?  still differs from the tool's files: [$(changed $w/orig .)]  .socket: $(find .socket -type f 2>/dev/null | wc -l) files"; summ $w/u.json
