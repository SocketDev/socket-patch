#!/bin/bash
# usage: symjs.sh <new work dir> <cli> <port>
# The JSON code of a vendored refusal when an npm-family lock is a link (the group commit's refusal, #627 and
# #898), beside #3157's PyPI rows: npm, pnpm, Yarn 1 and Bun, each with the lock a link into locks/ and a
# control. `../hapi.py <port> <log> has-flag@4.0.0` running.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
ev() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s' % (err.get('code') if isinstance(err,dict) else err)) if err else '')
def walk(o, depth=0):
    for x in o.get('events') or []:
        print('   '+'  '*depth+'event', x.get('action'), 'errorCode=%s'%x.get('errorCode'), 'cause=%s'%x.get('cause'), '|', (x.get('error') or x.get('reason') or '')[:96])
walk(e)
for k in ('vendor','vendored'):
    v=e.get(k)
    if isinstance(v,dict):
        ve=v.get('error'); print('   nested', k, 'status', v.get('status'), ('error %s' % (ve.get('code') if isinstance(ve,dict) else ve)) if ve else ''); walk(v,1)
PY
}
row() { local f; f="$W/$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_').json"
  ( cd "$2"; "$BIN" scan --mode vendored --yes --json $API > "$f" 2>"$f.err"; echo "$1: exit $?"; ev "$f"; echo "   changed: $(git -C "$2" status --short | tr '\n' ' ')"; echo "   .socket/vendor: $(ls .socket/vendor 2>/dev/null | tr '\n' ' ')" ) }
commit() { ( cd "$1"; printf 'node_modules\n' > .gitignore; git init -q .; $G add -A; $G commit -qm base ); }
pair() { local d=$W/$1 l=$W/$1-link
  cp -a "$d" "$l"; mkdir -p "$l/locks"; mv "$l/$2" "$l/locks/$2"; ln -s "locks/$2" "$l/$2"
  commit "$l"; commit "$d"; row "$1: $2 a link" "$l"; row "$1: $2 regular (control)" "$d"; }
PKG='{"name":"app","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n'
d=$W/npm; mkdir -p "$d"; printf "$PKG" > "$d/package.json"; ( cd "$d"; npm install --silent >/dev/null 2>&1 ); pair npm package-lock.json
d=$W/pnpm; mkdir -p "$d"; printf "$PKG" > "$d/package.json"; ( cd "$d"; pnpm install --silent >/dev/null 2>&1 ); pair pnpm pnpm-lock.yaml
d=$W/yarn1; mkdir -p "$d"; printf "$PKG" > "$d/package.json"; ( cd "$d"; yarn install --silent >/dev/null 2>&1 ); pair yarn1 yarn.lock
d=$W/bun; mkdir -p "$d"; printf "$PKG" > "$d/package.json"; ( cd "$d"; bun install >/dev/null 2>&1 ); pair bun bun.lock
