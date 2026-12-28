#!/bin/bash
# rows.sh <work-dir> <cli> <vendored|hosted|agent>: a Yarn 1 project on PKG (default minimist@1.2.5,
# which ships test/) with the .yarnclean that `yarn autoclean --init` writes: every install then
# deletes what its patterns match from node_modules (test, tests, docs, doc, example, assets, *.md
# and more, by base name, at any depth). The patch changes KEPT (default index.js) and GONE (default
# test/proto.js, which autoclean deletes), as a fix that ships with its test does.
#   vendored, hosted: the scan against ../hapi.py (which serves a tarball with both files changed),
#     `yarn install`, what is installed, `vex`, `vendor --check`, a clean frozen install, `vex`
#     again, a second scan, `rollback`.
#   agent: a two-file record staged from the registry tarball, `apply --offline`, `apply --check`,
#     `vex`, `apply --offline --force`, the checks again, `rollback`, `remove`.
# CLEAN=<text> replaces the generated .yarnclean. PORT (default 8731). ELINES: stderr lines shown.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=${3:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8731}; HAPI=${HAPI:-$HERE/../hapi.py}
PKG=${PKG:-minimist@1.2.5}; PN=${PKG%@*}; PV=${PKG##*@}; KEPT=${KEPT:-index.js}; GONE=${GONE:-test/proto.js}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
cd "$W"; PIDS=
if [ "$MODE" != agent ]; then python3 "$HAPI" $PORT "$W/api.log" $PKG=$KEPT+$GONE > "$W/api.out" 2>&1 & PIDS=$!; trap 'kill $PIDS 2>/dev/null' EXIT; sleep 4; fi
sp() { env CI=1 SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$W/proj" > $W/o.txt 2> $W/e.txt; local c=$?; echo "  \$ socket-patch $*   exit $c" | sed "s|$W|<W>|g"; python3 - $W/o.txt <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    if t: print('    stdout: ' + t[-900:].replace('\n','\n    stdout: '))
    sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:500]))
for w in e.get('warnings',[]):
    if 'berry' not in (w.get('code') or ''): print('      warning', w.get('code'), repr((w.get('detail') or '')[:600]))
PY
grep -v '^$' $W/e.txt | grep -v 'SOCKET_API_TOKEN\|Got: tok\|yarn 2+ (berry)' | head -${ELINES:-8} | cut -c1-700 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
mark() { [ -e "$1" ] && (grep -q 'socket-patched\|SOCKET_PATCHED\|zzz' "$1" && echo PATCHED || echo upstream) || echo absent; }
held() { local d=$W/proj/node_modules/$PN; echo "    installed $PN: $(ls -A $d 2>/dev/null | tr '\n' ' '); $KEPT: $(mark $d/$KEPT); $GONE: $(mark $d/$GONE); package.json sha: $(sha256sum $d/package.json 2>/dev/null | cut -c1-12)"; }
G() { git -c user.email=a@b.c -c user.name=a "$@"; }
mkdir -p proj && cd proj && git init -q .
printf '{"name":"root","version":"1.0.0","private":true,"dependencies":{"%s":"%s"}}\n' $PN $PV > package.json
yarn install --silent > "$W/inst.log" 2>&1; echo "== yarn $(yarn --version), $PKG; install exit $?"; held
if [ -n "${CLEAN:-}" ]; then printf '%b' "$CLEAN" > .yarnclean; else yarn autoclean --init > "$W/init.log" 2>&1; fi
echo "  .yarnclean ($([ -n "${CLEAN:-}" ] && echo given || echo "yarn autoclean --init")): $(grep -v '^#\|^$' .yarnclean | tr '\n' ' ')"
yarn autoclean --force > "$W/clean.log" 2>&1; echo "  yarn autoclean --force: exit $?; $(grep -o 'Removed [0-9]* files\|Saved [^.]*' "$W/clean.log" | tr '\n' ' ')"; held
printf 'node_modules/\n' > .gitignore; G add -A >/dev/null 2>&1; G commit -qm init
if [ "$MODE" = agent ]; then
  d=$(mktemp -d -p $W); (cd $d && npm pack $PKG --silent >/dev/null 2>&1 && tar xzf *.tgz)
  python3 - "$W/proj" "$d/package" "pkg:npm/$PKG" "$KEPT" "$GONE" <<'PY'
import hashlib, json, os, sys
root, pk, purl, kept, gone = sys.argv[1:]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
sock = os.path.join(root, ".socket"); os.makedirs(os.path.join(sock, "blobs"), exist_ok=True); files = {}
for f in (kept, gone):
    before = open(os.path.join(pk, f), "rb").read(); after = before + b"\n// SOCKET_PATCHED\n"
    for b in (before, after): open(os.path.join(sock, "blobs", gsha(b)), "wb").write(b)
    files["package/" + f] = {"beforeHash": gsha(before), "afterHash": gsha(after)}
man = {"patches": {purl: {"uuid": "eeeeeeee-0000-4000-8000-0000000000f1", "purl": purl, "publishedAt": "Fri, 27 Mar 2026 00:00:00 GMT", "exportedAt": "2026-01-01T00:00:00Z",
    "files": files, "vulnerabilities": {"GHSA-uvbu-ildv-ex01": {"cves": ["CVE-2026-7101"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}
json.dump(man, open(os.path.join(sock, "manifest.json"), "w")); print("  staged:", purl, sorted(files))
PY
  sp apply --offline --json; held
  sp apply --offline
  sp apply --check
  sp vex --product pkg:npm/root@1.0.0 -O -
  sp apply --offline --force --json; held
  sp apply --check
  sp vex --product pkg:npm/root@1.0.0 -O -
  sp rollback --offline --yes; held
  sp remove pkg:npm/$PKG --yes --offline
else
  sp scan --mode $MODE --yes --json
  G add -A >/dev/null 2>&1; G commit -qm patched >/dev/null 2>&1
  yarn install --silent > "$W/inst2.log" 2>&1; echo "  yarn install after the scan: exit $?"; held
  sp vex --product pkg:npm/root@1.0.0 -O -
  sp vex --product pkg:npm/root@1.0.0 --json -O "$W/vex.json"
  sp vendor --check
  rm -rf node_modules; yarn install --frozen-lockfile --silent > "$W/inst3.log" 2>&1; echo "  rm -rf node_modules; yarn install --frozen-lockfile: exit $?"; held
  sp vex --product pkg:npm/root@1.0.0 -O -
  sp scan --mode $MODE --yes --json; echo "    files the second scan changed: $(git status --porcelain | tr '\n' ' ')"
  sp rollback --yes --json
  echo "  the undone tree against the first commit: $(git diff --stat $(git rev-list --max-parents=0 HEAD) -- . ':!.socket' | tail -1)"
fi
