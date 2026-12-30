#!/bin/bash
# rows.sh <work-dir> <cli> <port>: the uv reinstall remedy (`uv sync --reinstall-package <name>`) in a uv
# workspace whose root does not depend on the patched package: only the member `lib` does. A hosted scan
# against ../pypi/pyapi.py (six 1.16.0) on <port>, the sync a workspace uses (`uv sync --all-packages`),
# the undo, the advisory, then the remedy as printed and with the workspace's own sync flags.
# A fresh <work-dir> per run (nothing is deleted).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3
[ -e "$W/used" ] && { echo "use a fresh work dir"; exit 2; }; touch "$W/used"
export UV_NO_PROGRESS=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
six() { f=$(ls .venv/lib/python*/site-packages/six.py 2>/dev/null); [ -n "$f" ] && tail -1 "$f" | cut -c1-40 || echo "(six is not installed)"; }
mk() { mkdir -p "$1/lib/src/lib" && cd "$1" && git init -q .
  printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = []\n\n[tool.uv.workspace]\nmembers = ["lib"]\n' > pyproject.toml
  printf '[project]\nname = "lib"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n\n[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n' > lib/pyproject.toml
  : > lib/src/lib/__init__.py
  uv lock -q --python 3.12 2>&1 | tail -2; uv sync -q --all-packages 2>&1 | tail -2; cp uv.lock ../uv.lock.before-$(basename "$1"); }
for remedy in printed all-packages package; do
  mk "$W/$remedy"; echo "== $remedy: locked and synced (uv sync --all-packages): $(six)"
  out=$(sp scan --mode hosted --yes); echo "  scan --mode hosted: exit=$?  $(grep -c 'patch/pypi/six' uv.lock) hosted reference(s) in uv.lock"
  uv sync -q --all-packages 2>&1 | tail -2; echo "  uv sync --all-packages: $(six)"
  out=$(sp rollback --yes); echo "  rollback: exit=$?"; printf '%s\n' "$out" | grep -oE 'run `uv sync[^`]*`' | sed 's/^/    advisory: /'
  cmp -s uv.lock ../uv.lock.before-$remedy && echo "  uv.lock restored byte for byte" || echo "  uv.lock differs"
  uv sync -q --all-packages 2>&1 | tail -2; echo "  uv sync --all-packages (plain): $(six)"
  case $remedy in
    printed) cmd="uv sync --reinstall-package six";;
    all-packages) cmd="uv sync --all-packages --reinstall-package six";;
    package) cmd="uv sync --package lib --reinstall-package six";;
  esac
  out=$($cmd 2>&1); echo "  \$ $cmd   exit=$?   $(six)"; printf '%s\n' "$out" | grep -E '^ [-+~] ' | sed 's/^/    /' | head -6
  uv sync -q --all-packages 2>&1 | tail -2; echo "  uv sync --all-packages afterwards: $(six)"
  python_ok=$(.venv/bin/python -c 'import six; print("import six: ok")' 2>&1 | tail -1); echo "  $python_ok"
done
