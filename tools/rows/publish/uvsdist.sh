#!/bin/bash
# uvsdist.sh <work-dir> <cli> <port> <vendored|hosted> [hatchling|setuptools|scm|uv_build|poetry-core|pdm-backend|flit_core]: what a uv library
# publishes after a pin. The library `mono` (dependencies = ["six==1.16.0"], a uv.lock, the named build
# backend), patched by pypi/pyapi.py on <port>. `uv build` (an sdist, then a wheel from it) before and
# after the scan: the sdist's pyproject.toml and file list, the wheel's Requires-Dist, then the sdist
# installed by name from a --find-links directory into a new venv by uv and by pip (--no-binary mono).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; BACKEND=${5:-hatchling}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 UV_CACHE_DIR=$W/uvcache-sdist-$MODE-$BACKEND
unset VIRTUAL_ENV
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/sdist-$MODE-$BACKEND; rm -rf $P $P.* $UV_CACHE_DIR; mkdir -p $P/src/mono; cd $P
case $BACKEND in
  hatchling) BS='requires = ["hatchling"]\nbuild-backend = "hatchling.build"';;
  setuptools) BS='requires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"';;
  uv_build) BS='requires = ["uv_build>=0.11,<0.12"]\nbuild-backend = "uv_build"';;
  scm) BS='requires = ["setuptools>=64", "setuptools-scm>=8"]\nbuild-backend = "setuptools.build_meta"';;
  poetry-core) BS='requires = ["poetry-core>=2.0"]\nbuild-backend = "poetry.core.masonry.api"';;
  pdm-backend) BS='requires = ["pdm-backend"]\nbuild-backend = "pdm.backend"';;
  flit_core) BS='requires = ["flit_core>=3.9"]\nbuild-backend = "flit_core.buildapi"';;
esac
printf '.venv\n*.egg-info\ndist/\n' > .gitignore
printf '[project]\nname = "mono"\nversion = "0.1.0"\ndescription = "mono"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[build-system]\n'"$BS"'\n' > pyproject.toml
printf 'import six\n' > src/mono/__init__.py
uv lock -q; uv sync -q --locked; git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
build() { rm -rf dist $P.$1; o=$(uv build 2>&1); echo "  [$1] uv build: exit $? $(echo "$o" | grep -i 'error\|warn' | head -2 | tr '\n' ' ' | cut -c1-300)"
  mkdir -p $P.$1/x $P.$1/links; cp dist/*.tar.gz $P.$1/links/; tar xzf dist/mono-0.1.0.tar.gz -C $P.$1/x
  echo "  [$1] files in the sdist: $(cd $P.$1/x/mono-0.1.0 && find . -type f | sed 's|^\./||' | sort | tr '\n' ' ' | cut -c1-420) ($(find $P.$1/x -type f | wc -l) files, $(du -sb $P.$1/x | cut -f1) bytes)"
  echo "  [$1] [tool.uv.sources] in the sdist's pyproject.toml: $(grep -A3 'tool.uv.sources' $P.$1/x/mono-0.1.0/pyproject.toml | tail -n +2 | tr '\n' ' ' | cut -c1-330)"
  echo "  [$1] files of the sdist that name the patch host: $(grep -rl "127.0.0.1:$PORT" $P.$1/x | sed "s|$P.$1/x/mono-0.1.0/||" | tr '\n' ' ')"
  echo "  [$1] the wheel's Requires-Dist: $(unzip -p dist/mono-0.1.0-py3-none-any.whl 'mono-0.1.0.dist-info/METADATA' | grep '^Requires-Dist' | tr '\n' ' ')"
  for tool in uv pip; do rm -rf $P.$1/venv-$tool; uv venv -q $P.$1/venv-$tool
    if [ $tool = uv ]; then o=$(cd $P.$1 && UV_CACHE_DIR=$P.$1/cache uv pip install -q --python venv-uv/bin/python --no-binary mono --find-links links mono 2>&1); c=$?
    else uv pip install -q --python $P.$1/venv-pip/bin/python pip > /dev/null 2>&1; o=$(cd $P.$1 && venv-pip/bin/python -m pip install -q --no-cache-dir --no-binary mono --find-links links mono 2>&1); c=$?; fi
    echo "  [$1] $tool installs the sdist where the checkout is not: exit $c [six: $(tail -1 $P.$1/venv-$tool/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-40)] $(echo "$o" | grep -m2 -i 'error\|not found' | tr '\n' ' ' | cut -c1-300)"
  done; }
echo "== uv $(uv --version | cut -d' ' -f2), $MODE, $BACKEND"; build before
$SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo "  scan --mode $MODE: exit $?"; grep -v 'api-token\|Got: tok\|^$\|Saved about' $W/scan.out | tail -${TAILN:-7} | sed 's/^/  | /' | cut -c1-420
echo "  git status: $(git status --short | tr '\n' ';')"; git diff pyproject.toml | grep '^[+-][^+-]' | cut -c1-300 | sed 's/^/    /'
git add -A; git -c user.email=a@b -c user.name=a commit -qm scanned
build after
