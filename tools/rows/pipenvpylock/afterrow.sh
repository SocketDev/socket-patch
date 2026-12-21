#!/bin/bash
# afterrow.sh <scratch> <pipenv-version> <hosted|vendored>: after the scan of a two-dependency `use_pylock`
# project, what Pipenv's own commands do to the two locks in a fresh checkout, and what socket-patch says next.
S=$1; v=$2; MODE=$3; SP=$S/work/sp-main; PORT=8473; TR=/home/user/socket-patch/target/tmp/pypi-pm-tools
UV=${UVBIN:-$S/work/pl/uvs/0.13.5/bin/uv}
seed=$([ $v = 2026.8.0 ] && echo setuptools==69.5.1 || echo setuptools==84.2.1)
export PATH=$S/work/pl/shim-$v:$PATH SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
export PIPENV_VENV_IN_PROJECT=1 PIPENV_PYTHON=$TR/pipenv-$v/bin/python PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 WORKON_HOME=$S/work/pl/workon PIPENV_CACHE_DIR=$TR/pipenv-cache
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
w=$S/work/pl/after-$v-$MODE; rm -rf $w; mkdir -p $w/scanned $w/orig; for f in Pipfile Pipfile.lock pylock.toml; do cp $S/work/pl/p2-$v/$f $w/scanned/; cp $S/work/pl/p2-$v/$f $w/orig/; done
(cd $w/scanned && $SP scan --mode $MODE --yes --json $API > $w/s1.json 2>$w/s1.err; echo "== pipenv $v, $MODE: scan exit $?")
six() { $1 -c 'import six,sys; s=open(six.__file__).read(); print("PATCHED" if "socket-patched" in s else "unpatched")' 2>/dev/null || echo "NOT INSTALLED"; }
wired() { for f in Pipfile.lock pylock.toml; do printf '%s:%s ' $f "$(grep -q '127.0.0.1:8473\|\.socket/vendor' $1/$f && echo wired || echo registry)"; done; }
changed() { for f in Pipfile Pipfile.lock pylock.toml; do cmp -s $1/$f $2/$f || printf '%s ' $f; done; }
for cmd in "sync" "install" "lock" "install --skip-lock" "update --outdated" "requirements"; do
  n=$(echo $cmd | tr -d ' -'); f=$w/$n; rm -rf $f; mkdir -p $f; (cd $w/scanned && tar cf - .) | (cd $f && tar xf -); cd $f
  $UV venv -q .venv --python $TR/pipenv-$v/bin/python; $UV pip install -q --python .venv/bin/python pip==24.0 $seed
  pipenv $cmd > ../$n.log 2>&1; code=$?
  echo " pipenv $cmd: exit $code  six: $(six .venv/bin/python)  changed since the scan: [$(changed $w/scanned .)]  now: $(wired .)"
  if [ -n "$(changed $w/scanned .)" ]; then
    $SP vex --product pkg:pypi/demo@1.0.0 $API > ../$n-vex.json 2>../$n-vex.err; echo "    vex: exit $? $(python3 -c "
import json
try:
    d=json.load(open('../$n-vex.json')); print(len(d.get('statements',[])),'statements', sorted({s.get('status') for s in d.get('statements',[])}))
except Exception as x: print('no document')") $(grep -v 'api-token\|Got: tok' ../$n-vex.err | head -2 | cut -c1-300 | tr '\n' ' ')"
  fi
done
