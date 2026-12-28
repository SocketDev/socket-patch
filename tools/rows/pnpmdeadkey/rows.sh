#!/bin/bash
# rows.sh <work-dir> <cli> [workspace|single]: a pnpm project (the pnpm on PATH; run it under pnpm
# 11 or later) on PKG, vendored by `scan --mode vendored` against ../hapi.py. The scan writes the
# override to pnpm-workspace.yaml and to package.json's `pnpm.overrides`; pnpm 11 and later warn on
# every command that the `pnpm` field of package.json is no longer read. The row prints that
# warning, then does what it asks: deletes the `pnpm` field from package.json. Then the frozen
# install on a store of its own, `vendor --check`, `vex`, `list`, a second scan (does it put the
# key back?), the install's warning again, `rollback`, and the tree against the first commit.
# PKG (default left-pad@1.3.0); PORT (default 8771). Refuses a work directory that exists; stops
# its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=${3:-workspace}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8771}; HAPI=${HAPI:-$HERE/../hapi.py}; PKG=${PKG:-left-pad@1.3.0}; PN=${PKG%@*}; PV=${PKG##*@}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1
cd "$W"; python3 "$HAPI" $PORT "$W/api.log" $PKG > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4
sp() { env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-1500:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:700]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:900]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok' | head -${ELINES:-8} | cut -c1-900 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
inst() { pnpm install "$@" > "$W/inst.log" 2>&1; echo "  \$ pnpm install $*   exit $?"; grep -i 'WARN\|ERR' "$W/inst.log" | grep -v 'deprecated\|time. field' | head -4 | cut -c1-400 | sed "s|$W|<W>|g; s/^/    /"; f=$(node -e 'try{console.log(require.resolve(process.argv[1]+"/index.js",{paths:[process.argv[2]]}))}catch(e){console.log("")}' $PN "$W/proj$APP"); echo "    the installed $PN: $([ -n "$f" ] && (grep -q socket-patched "$f" && echo PATCHED || echo upstream) || echo "not installed")"; }
mkdir -p proj && cd proj && git init -q .
if [ $SHAPE = workspace ]; then APP=/apps/web; mkdir -p apps/web
  printf '{"name":"mono","version":"1.0.0","private":true,"packageManager":"pnpm@%s"}\n' "$(pnpm --version)" > package.json
  printf 'packages:\n  - "apps/*"\n' > pnpm-workspace.yaml
  printf '{"name":"web","version":"1.0.0","private":true,"dependencies":{"%s":"%s"}}\n' $PN $PV > apps/web/package.json
else APP=; printf '{"name":"app","version":"1.0.0","private":true,"packageManager":"pnpm@%s","dependencies":{"%s":"%s"}}\n' "$(pnpm --version)" $PN $PV > package.json; fi
printf 'node_modules/\n' > .gitignore
echo "== pnpm $(pnpm --version), $SHAPE, $PKG"; inst; G add -A >/dev/null 2>&1; G commit -qm init
sp scan --mode vendored --yes --json
G add -A >/dev/null 2>&1; G commit -qm vendored >/dev/null 2>&1
echo "    package.json: $(cat package.json | cut -c1-400)"; echo "    pnpm-workspace.yaml: $(tr '\n' '|' < pnpm-workspace.yaml | cut -c1-300)"
inst
echo "  -- the user does what the warning says: the \`pnpm\` field is deleted from package.json"
node -e 'const fs=require("fs");const p=JSON.parse(fs.readFileSync("package.json","utf8"));delete p.pnpm;fs.writeFileSync("package.json",JSON.stringify(p)+"\n")'
G add -A >/dev/null 2>&1; G commit -qm 'drop the dead key' >/dev/null 2>&1
rm -rf node_modules apps/*/node_modules; inst --frozen-lockfile --store-dir $W/store2
sp vendor --check
sp vex --product pkg:npm/app@1.0.0 -O -
sp list --json
sp apply --check
sp scan --mode vendored --yes --json; echo "    files the second scan changed: $(git status --porcelain | tr '\n' ' ')"; echo "    package.json: $(cat package.json | cut -c1-300)"
inst
sp rollback --yes --json
echo "    the undone tree against the first commit: $(git diff --stat $(git rev-list --max-parents=0 HEAD) -- . ':!.socket' | tail -3 | tr '\n' '|')"; echo "    package.json: $(cat package.json | cut -c1-300)"; echo "    pnpm-workspace.yaml: $( [ -e pnpm-workspace.yaml ] && tr '\n' '|' < pnpm-workspace.yaml | cut -c1-300 || echo absent)"
inst --frozen-lockfile
