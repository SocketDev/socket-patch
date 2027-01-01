#!/bin/bash
# py.sh <work-dir> <cli> <port> <six wheel>: the usual Docker dependency layer of a Poetry,
# PDM or Pipenv project before and after `scan --mode vendored` (#2489's "Not run" line).
# The stand-in is ../pypi/pyapi.py serving one patch of six 1.16.0 (member six.py), started
# by the caller on <port>. The layer is the files its COPY names, alone in an empty
# directory, then its RUN; then the same with `.socket/vendor` copied first.
#   Poetry: COPY pyproject.toml poetry.lock ./   RUN poetry install --no-root
#   PDM:    COPY pyproject.toml pdm.lock ./      RUN pdm sync --prod --no-self
#   Pipenv: COPY Pipfile Pipfile.lock ./         RUN pipenv sync   (the project venv, not --system)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3
PDMV=${PDMV:-2.29.7}; PEV=${PEV:-2027.0.1}
export POETRY_VIRTUALENVS_IN_PROJECT=true PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 PDM_CHECK_UPDATE=0 NO_COLOR=1
pd() { uvx -q pdm==$PDMV "$@"; }
pe() { uvx -q --python 3.12 pipenv==$PEV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
pyproject() { printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n%s' "$1" > pyproject.toml; }
mk() { rm -rf "$W/$1"; mkdir -p "$W/$1"; cd "$W/$1"; git init -q .; }
(mk po; pyproject $'\n[tool.poetry]\npackage-mode = false\n'; poetry lock -q 2>&1 | tail -1)
(mk pd; pyproject ''; pd lock -q 2>&1 | tail -1; rm -rf .pdm-python .venv demo.egg-info)
(mk pe; printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' > Pipfile; pe lock >lock.log 2>&1 || tail -3 lock.log; rm -rf .venv lock.log)
files() { case $1 in po) echo "pyproject.toml poetry.lock";; pd) echo "pyproject.toml pdm.lock";; pe) echo "Pipfile Pipfile.lock";; esac; }
run() { case $1 in po) poetry install --no-root 2>&1;; pd) pd sync --prod --no-self 2>&1;; pe) pe sync 2>&1;; esac; }
cmdname() { case $1 in po) echo "poetry install --no-root";; pd) echo "pdm sync --prod --no-self";; pe) echo "pipenv sync";; esac; }
n=0
layer() { # layer <fx> <label> <project> [copy]
  n=$((n+1)); local fx=$1 L=$2 P=$3 K=$W/layer$n out rc
  mkdir -p "$K"; for f in $(files $fx); do cp "$P/$f" "$K/"; done
  [ -n "${4:-}" ] && { mkdir -p "$K/.socket"; cp -a "$P/.socket/vendor" "$K/.socket/"; }
  out=$(cd "$K" && run $fx); rc=$?
  six=$(tail -1 "$K"/.venv/lib/python*/site-packages/six.py 2>/dev/null | cut -c1-50)
  printf '  [%s %s] COPY %s%s; %s: exit %s  %s | six.py ends: %s\n' "$fx" "$L" "$(files $fx)" "${4:+ and .socket/vendor}" "$(cmdname $fx)" "$rc" \
    "$(printf '%s' "$out" | grep -i -E 'error|No such file|not found|does not exist|Failed|Installing six|Install' | grep -v -i 'Installing dependencies from lock' | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-360)" "${six:-not installed}"
}
for fx in po pd pe; do
  echo "== $fx: $(case $fx in po) poetry --version;; pd) echo "PDM $PDMV";; pe) echo "Pipenv $PEV";; esac)"
  layer $fx before "$W/$fx"
  d=$W/$fx-vendored; rm -rf "$d"; cp -a "$W/$fx" "$d"
  out=$(sp "$d" scan --mode vendored --yes); code=$?
  echo "  [$fx] scan --mode vendored: exit $code; $(printf '%s\n' "$out" | grep -m1 -E 'Vendored|vendored' | cut -c1-100); changed: $(cd "$d" && git status --short 2>/dev/null | tr '\n' ' ' | cut -c1-160); Docker or image in the output: $(printf '%s\n' "$out" | grep -c -i -E 'docker|image')"
  echo "  [$fx] the pin: $(cd "$d" && grep -h -m2 -E 'socket/vendor' poetry.lock pdm.lock Pipfile.lock 2>/dev/null | tr -s ' ' | tr '\n' ' ' | cut -c1-220)"
  layer $fx vendored "$d"
  layer $fx vendored+copy "$d" copy
done
