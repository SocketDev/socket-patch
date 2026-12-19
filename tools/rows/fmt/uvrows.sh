#!/bin/bash
# uvrows.sh <work-dir> <cli> [mode]: a uv project's hosted (or vendored)
# wiring after a TOML formatter respelled it (fold_uv.py), with real uv
# and a patched idna 3.6 (../pypi/pyapi.py). Two projects: idna as a
# direct dependency, and as a transitive one under a `[tool.uv]` table of
# the project's own. For each respelling: uv's own check and a locked
# sync from a fresh checkout, then a rescan, a newer patch (the stand-in
# restarted under another uuid and marker), rollback and remove.
# uv's check runs while the stand-in serves the pinned patch: uv reads the
# pinned wheel's metadata. NOTES=1 prints each row's first two warnings.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=${3:-hosted}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8781}; WHEEL=idna-3.6-py3-none-any.whl
cd "$W"; mkdir -p dl
[ -f dl/$WHEEL ] || uv run --no-project --with pip python -m pip download -q --no-deps --only-binary :all: -d dl idna==3.6 2>/dev/null || pip download -q --no-deps --only-binary :all: -d dl idna==3.6
api() { [ -f api.pid ] && kill "$(cat api.pid)" 2>/dev/null; sleep 0.3
  PYAPI_UUID=$1 PYAPI_MARKER=$'\n# '"$2"$'\n' python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$W/dl/$WHEEL" idna 3.6 idna/core.py > "$W/api.out" 2>&1 & echo $! > api.pid; sleep 1; }
trap '[ -f api.pid ] && kill "$(cat api.pid)" 2>/dev/null' EXIT
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" > "$W/last.out" 2>&1; }
note() { [ -n "${NOTES:-}" ] && grep -v 'SOCKET_API_TOKEN' "$W/last.out" | grep -m2 '^Warning: \|^Error: ' | cut -c1-230 | sed 's/^/        /'; grep -m1 '^Error: ' "$W/last.out" | cut -c1-300 | sed 's/^/        /'; }
mk() { rm -rf "fresh-$1"; mkdir "fresh-$1"; cd "fresh-$1"; git init -q .; }
if [ ! -d fresh-tr/.venv ]; then
  (mk di; printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = ["idna==3.6"]\n' > pyproject.toml; uv lock -q; uv sync -q)
  (mk tr; printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = ["yarl==1.9.4"]\n\n[tool.uv]\nconstraint-dependencies = ["idna==3.6"]\n' > pyproject.toml; uv lock -q; uv sync -q)
fi
V1=a0000000-1111-4111-8111-000000000000; V2=b0000000-2222-4222-8222-000000000000
marker() { tail -1 "$1"/.venv/lib/python*/site-packages/idna/core.py 2>/dev/null; }
for fx in di tr; do
  api $V1 "patched v1"
  rm -rf p1-$fx; cp -a fresh-$fx p1-$fx; sp p1-$fx scan --mode $MODE --yes; echo "## $fx [$MODE] first scan: exit $?"; note
  api $V2 "patched v2"
  rm -rf p2-$fx; cp -a fresh-$fx p2-$fx; sp p2-$fx scan --mode $MODE --yes; echo "## $fx [$MODE] first scan of the newer patch: exit $?"
  for how in asis fold indent subtable; do
    view() { rm -rf "$2"; cp -a "$1" "$2"; [ $how = asis ] || python3 "$HERE/fold_uv.py" "$2/pyproject.toml" $how; }
    view p1-$fx s1; view p2-$fx s2; view fresh-$fx s0
    api $V1 "patched v1"
    echo "== $fx/$how: uv lock --check: exit $(cd s1 && uv lock --check -q >/dev/null 2>&1; echo $?)"
    rm -rf co; cp -a s1 co; rm -rf co/.venv; (cd co && uv sync -q --locked >/dev/null 2>&1; echo "   fresh checkout, uv sync --locked: exit $? installs [$(marker .)]")
    rm -rf r; cp -a s1 r; sp r scan --mode $MODE --yes; c=$?
    echo "   rescan: exit $c; pyproject $(cmp -s r/pyproject.toml s1/pyproject.toml && echo unchanged || echo CHANGED), uv.lock $(cmp -s r/uv.lock s1/uv.lock && echo unchanged || echo CHANGED)"; note
    for undo in "rollback --yes" "remove pkg:pypi/idna@3.6 --yes"; do
      rm -rf r; cp -a s1 r; sp r $undo; c=$?
      echo "   ${undo%% *}: exit $c; pyproject $(cmp -s r/pyproject.toml s0/pyproject.toml && echo "as the formatter leaves the pre-scan file" || echo DIFFERS), uv.lock $(cmp -s r/uv.lock s0/uv.lock && echo "as before the scan" || echo DIFFERS); uv lock --check: exit $(cd r && uv lock --check -q >/dev/null 2>&1; echo $?)"; note
      cmp -s r/pyproject.toml s0/pyproject.toml || diff r/pyproject.toml s0/pyproject.toml | cut -c1-150 | head -8 | sed 's/^/        /'
    done
    [ $MODE = vendored ] && { rm -rf r; cp -a s1 r; sp r vendor --check; echo "   vendor --check: exit $?"; note; }
    api $V2 "patched v2"
    rm -rf r; cp -a s1 r; sp r scan --mode $MODE --yes; c=$?
    echo "   newer patch: exit $c; pyproject $(cmp -s r/pyproject.toml s2/pyproject.toml && echo "as a first scan of it" || echo DIFFERS), uv.lock $(cmp -s r/uv.lock s2/uv.lock && echo "as a first scan of it" || echo DIFFERS); uv lock --check: exit $(cd r && uv lock --check -q >/dev/null 2>&1; echo $?); locked sync installs [$(cd r && rm -rf .venv && uv sync -q --locked >/dev/null 2>&1; marker .)]"; note
    cmp -s r/pyproject.toml s2/pyproject.toml || diff r/pyproject.toml s2/pyproject.toml | cut -c1-150 | head -8 | sed 's/^/        /'
  done
done
