#!/bin/bash
# usage: row.sh <work-dir> <cli>
# PDM's package cache (`install.cache = true`) under agent mode, PDM 2.29.7
# through uvx. Two projects share one cache: `a` with
# `install.cache_method = symlink` (the default: each file of the release is
# a link into <cache>/packages/<wheel>.cache/), `h` with `hardlink`. Per
# project: `apply --offline`, which copies hold the patch (the project's,
# the cache's), `apply --check`, `vex`, `pdm sync`, `rollback`, the copies
# again. Then a same-size patch over a precompiled timestamp .pyc: which
# code Python runs after the apply and after the rollback.
set -u
W=${1:?work dir}; SP=${2:?cli}; HERE=$(cd "$(dirname "$0")" && pwd)
export HOME=$W/home PDM_CHECK_UPDATE=0 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
PDM="uvx pdm==2.29.7"; MARK='\n# SOCKET_PATCHED\n'
mkdir -p "$W/home"
mk() { # <dir> <method>
  rm -rf "$W/$1"; mkdir -p "$W/$1"; cd "$W/$1"
  printf '[project]\nname = "rowapp"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["six==1.16.0"]\n\n[tool.pdm]\ndistribution = false\n' > pyproject.toml
  $PDM config --local install.cache true >/dev/null 2>&1
  $PDM config --local install.cache_method "$2" >/dev/null 2>&1
  $PDM config --local venv.in_project true >/dev/null 2>&1
  $PDM install >/dev/null 2>&1 || echo "pdm install failed in $1"
}
state() { for f in "$SITE/six.py" "$CACHE"; do printf '   %s: %s marker line(s), %s link(s), %s\n' "${f#$W/}" "$(grep -c SOCKET_PATCHED "$f")" "$(stat -c %h "$f")" "$([ -L "$f" ] && echo symlink || echo file)"; done; }
for row in "a symlink" "h hardlink"; do
  set -- $row; mk "$1" "$2"; SITE=$(echo "$W/$1"/.venv/lib/python*/site-packages)
  CACHE=$HOME/.cache/pdm/packages/six-1.16.0-py2.py3-none-any.whl.cache/six.py
  echo "== $1: install.cache_method = $2"; state
  python3 "$HERE/../stage.py" . "eeeeeeee-0000-4000-8000-000000000001=pkg:pypi/six@1.16.0=six.py=$SITE/six.py=$MARK" >/dev/null
  "$SP" apply --offline 2>&1 | tail -1; echo "   apply exit ${PIPESTATUS[0]}"; state
  "$SP" apply --check --offline 2>&1 | tail -1
  "$SP" vex --offline --product pkg:generic/rowapp@0.1.0 2>&1 | grep -oE '"status": *"[a-z_]+"' | head -2
  $PDM sync 2>&1 | grep -i 'synced\|update\|install' | head -2
  "$SP" rollback --offline 2>&1 | tail -1; state
  cmp -s "$SITE/six.py" "$CACHE" && echo "   the project's copy equals the cache's again"
done
cd "$W/h"; SITE=$(echo .venv/lib/python*/site-packages); rm -rf .socket
.venv/bin/python -m compileall -q "$SITE/six.py"
.venv/bin/python -c "import six; print('== same-size patch over a timestamp .pyc; before:', six.__version__)"
python3 - "$SITE/six.py" <<'PY'
import hashlib, json, os, sys
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before = open(sys.argv[1], "rb").read()
after = before.replace(b'__version__ = "1.16.0"', b'__version__ = "9.99.9"', 1)
assert len(after) == len(before) and after != before
os.makedirs(".socket/blobs", exist_ok=True)
for b in (before, after): open(".socket/blobs/" + gsha(b), "wb").write(b)
purl = "pkg:pypi/six@1.16.0"
json.dump({"patches": {purl: {"uuid": "eeeeeeee-0000-4000-8000-000000000002", "purl": purl,
    "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"six.py": {"beforeHash": gsha(before), "afterHash": gsha(after)}},
    "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}, open(".socket/manifest.json", "w"))
PY
"$SP" apply --offline 2>&1 | tail -1
.venv/bin/python -c "import six; print('   after apply:', six.__version__)"
"$SP" rollback --offline 2>&1 | tail -1
.venv/bin/python -c "import six; print('   after rollback:', six.__version__)"
