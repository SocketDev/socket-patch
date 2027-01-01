#!/bin/bash
# usage: symcode.sh <new work dir> <cli> <port>
# The JSON code of a PyPI vendored refusal raised while wiring (#3157): a project whose lock is a link, per
# tool, `scan --mode vendored --yes --json`. `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py`
# running; needs `uv`. Prints each event's action, errorCode and cause, then `git status`.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
ev() { python3 - "$1" <<'PY'
import json,sys
e=json.load(open(sys.argv[1]))
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), 'cause=%s'%o.get('cause'), '|', (o.get('error') or o.get('reason') or '')[:110])
PY
}
row() { # row <label> <dir> [cwd below dir]
  local f; f="$W/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_').json"
  ( cd "$2/${3:-.}"; "$BIN" scan --mode vendored --yes --json $API > "$f" 2>/dev/null; echo "$1: exit $?"; ev "$f"; echo "   changed: $(git -C "$2" status --short | tr '\n' ' ')" )
}
# requirements.txt as a link, and the control
d=$W/req; mkdir -p "$d/shared"; printf 'six==1.16.0\n' > "$d/shared/requirements.txt"; ln -s shared/requirements.txt "$d/requirements.txt"
( cd "$d"; git init -q .; $G add -A; $G commit -qm base ); row "requirements.txt a link" "$d"
d=$W/req-ctl; mkdir -p "$d"; printf 'six==1.16.0\n' > "$d/requirements.txt"; ( cd "$d"; git init -q .; $G add -A; $G commit -qm base ); row "requirements.txt regular (control)" "$d"
# uv.lock as a link; the same project from locks/ (the backend's coded refusal); the control
d=$W/uv; mkdir -p "$d/locks"; printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' > "$d/pyproject.toml"
( cd "$d"; uv lock -q 2>/dev/null; mv uv.lock locks/uv.lock; ln -s locks/uv.lock uv.lock; git init -q .; $G add -A; $G commit -qm base )
row "uv.lock a link" "$d"; row "the same, in locks/ (no pyproject.toml)" "$d" locks
d=$W/uv-ctl; mkdir -p "$d"; cp "$W/uv/pyproject.toml" "$d/"; cp "$W/uv/locks/uv.lock" "$d/uv.lock"; ( cd "$d"; git init -q .; $G add -A; $G commit -qm base ); row "uv.lock regular (control)" "$d"
