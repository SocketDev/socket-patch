#!/bin/bash
# mk.sh <scratch> <pipenv-version> [p|p2]: a `[pipenv] use_pylock = true` project locked and installed by the
# Pipenv the repository's suite bootstrapped (target/tmp/pypi-pm-tools/pipenv-<version>): p holds six only,
# p2 six and idna. Writes <scratch>/work/pl/<p|p2>-<version>/{Pipfile,Pipfile.lock,pylock.toml}.
S=$1; v=$2; P=${3:-p}; TR=/home/user/socket-patch/target/tmp/pypi-pm-tools
d=$S/work/pl/$P-$v; rm -rf $d; mkdir -p $d && cd $d
extra=$([ $P = p2 ] && printf 'idna = "==3.7"\n')
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n%s\n[dev-packages]\n\n[pipenv]\nuse_pylock = true\n' "$extra" > Pipfile
seed=$([ $v = 2026.8.0 ] && echo setuptools==69.5.1 || echo setuptools==84.2.1)
uv venv -q .venv --python $TR/pipenv-$v/bin/python && uv pip install -q --python .venv/bin/python pip==24.0 $seed
env PIPENV_VENV_IN_PROJECT=1 PIPENV_PYTHON=$TR/pipenv-$v/bin/python PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 \
  WORKON_HOME=$S/work/pl/workon PIPENV_CACHE_DIR=$TR/pipenv-cache $TR/pipenv-$v/bin/pipenv install --python $TR/pipenv-$v/bin/python > install.log 2>&1
echo "[$v] pipenv install exit $? files: $(ls | tr '\n' ' ')"
