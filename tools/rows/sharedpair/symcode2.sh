#!/bin/bash
# usage: symcode2.sh <new work dir> <cli> <port> [scan|get]
# #3157's "Not run" list: the JSON code of a PyPI vendored refusal raised while wiring, for the flavors
# symcode.sh leaves out: Poetry, PDM, a PEP 751 pylock.toml, a PEP 723 script lock. Each project twice: the
# lock a link into locks/, and a regular file (the control). `scan --mode vendored --yes --json`, or with
# `get` as the fourth argument `get pkg:pypi/six@1.16.0 --mode vendored --yes --json`.
# `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py` running; needs uv and poetry (PDM through uvx).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; CMD=${4:-scan}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
ev() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s' % (err.get('code') if isinstance(err,dict) else err)) if err else '')
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), 'cause=%s'%o.get('cause'), '|', (o.get('error') or o.get('reason') or '')[:96])
PY
}
row() { # row <label> <dir>
  local f; f="$W/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_').json"
  ( cd "$2"
    if [ "$CMD" = get ]; then "$BIN" get pkg:pypi/six@1.16.0 --mode vendored --yes --json $API > "$f" 2>"$f.err"
    else "$BIN" scan --mode vendored --yes --json $API > "$f" 2>"$f.err"; fi
    echo "$1: exit $?"; ev "$f"; echo "   changed: $(git -C "$2" status --short | tr '\n' ' ')" )
}
commit() { ( cd "$1"; git init -q .; $G add -A; $G commit -qm base ); }
pair() { # pair <name> <lock file>: <name> has the regular lock; make <name>-link from it
  local d=$W/$1 l=$W/$1-link
  cp -a "$d" "$l"; mkdir -p "$l/locks"; mv "$l/$2" "$l/locks/$2"; ln -s "locks/$2" "$l/$2"
  commit "$l"; commit "$d"
  row "$1: $2 a link" "$l"; row "$1: $2 regular (control)" "$d"
}
PYPROJECT='[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n'
# Poetry
d=$W/poetry; mkdir -p "$d"; printf "$PYPROJECT"'\n[tool.poetry]\npackage-mode = false\n' > "$d/pyproject.toml"
( cd "$d"; poetry lock -q >/dev/null 2>&1 ); [ -f "$d/poetry.lock" ] && pair poetry poetry.lock || echo "poetry: no lock written"
# PDM
d=$W/pdm; mkdir -p "$d"; printf "$PYPROJECT" > "$d/pyproject.toml"
( cd "$d"; uvx -q pdm==2.29.7 lock -q >/dev/null 2>&1; rm -rf .pdm-python .venv .pdm-build ); [ -f "$d/pdm.lock" ] && pair pdm pdm.lock || echo "pdm: no lock written"
# PEP 751
d=$W/pylock; mkdir -p "$d"; printf "$PYPROJECT" > "$d/pyproject.toml"
( cd "$d"; uv lock -q 2>/dev/null; uv export -q --format pylock.toml -o pylock.toml >/dev/null 2>&1; rm -f uv.lock ); [ -f "$d/pylock.toml" ] && pair pylock pylock.toml || echo "pylock: no lock written"
# PEP 723 script lock
d=$W/script; mkdir -p "$d"; printf '# /// script\n# requires-python = ">=3.12"\n# dependencies = ["six==1.16.0"]\n# ///\nimport six\nprint(six.__version__)\n' > "$d/tool.py"
( cd "$d"; uv lock -q --script tool.py 2>/dev/null ); [ -f "$d/tool.py.lock" ] && pair script tool.py.lock || echo "script: no lock written"
