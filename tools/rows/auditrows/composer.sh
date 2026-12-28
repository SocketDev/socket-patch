#!/bin/bash
# composer.sh <new-work-dir> <cli> <repo> <vendored|hosted>: does `composer audit` still name a
# package after a scan pins it? One project on PKG (default firebase/php-jwt@v5.5.1, which has a
# live advisory), installed by the real Composer; `composer audit` and `composer audit --locked`
# before the scan (the control); then
#   vendored: a staged record (../stage.py) and `vendor` through ../undofail/drive.sh (build the
#             repository's scratch_drive test target first), `composer install`, both audits;
#   hosted:   `scan --mode hosted` against ../composer/capi.py (the lock only: its zip is never
#             served, so there is no reinstall), `composer audit --locked`.
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; MODE=${4:-vendored}; HERE=$(cd "$(dirname "$0")" && pwd)
PKG=${PKG:-firebase/php-jwt@v5.5.1}; PN=${PKG%@*}; PV=${PKG##*@}; FILE=${FILE:-src/JWT.php}; PORT=${PORT:-8771}
export COMPOSER_HOME="$W/chome" COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1 NO_COLOR=1
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
mkdir -p "$W/proj" "$W/home" && cd "$W/proj" && git init -q .
printf '{"name":"acme/app","require":{"%s":"%s"}}\n' "$PN" "$PV" > composer.json; printf '/vendor/\n' > .gitignore
composer install > "$W/inst.log" 2>&1; echo "== $(composer --version | cut -d' ' -f1-3), $PKG, $MODE; composer install exit $?; installed: $(python3 -c "
import json; d=json.load(open('vendor/composer/installed.json')); print([(p['name'], p['version']) for p in d['packages']])" 2>&1 | cut -c1-200)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
audit() { local flag out rc; for flag in "" "--locked"; do
    [ "$1" = "after-hosted" ] && [ -z "$flag" ] && continue
    out=$(cd "$W/proj" && composer audit $flag 2>&1); rc=$?; printf '%s\n' "$out" > "$W/audit-$1$flag.log"
    echo "  [$1] \$ composer audit $flag   exit $rc; names $PN: $(printf '%s' "$out" | grep -c "$PN") lines; $(printf '%s' "$out" | grep -i 'Found\|No security\|advisor\|error' | head -3 | tr -s ' ' | tr '\n' '|' | cut -c1-240)"; done; }
show() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('    unparsed', x); sys.exit()
if 'statements' in e: print('    vex:', sorted((s.get('status'), s.get('justification'), s['vulnerability'].get('name')) for s in e['statements'])); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:400]))
PY
}
lock() { python3 -c "
import json,sys; d=json.load(open('composer.lock'))
for p in d['packages']:
    if p['name']==sys.argv[1]: print('  composer.lock:', p['name'], p['version'], 'dist', {k:(v if k!='url' else v[:120]) for k,v in (p.get('dist') or {}).items()}, 'source' if p.get('source') else 'no source')" "$PN" | sed "s|$W|<W>|g"; }
audit before
if [ "$MODE" = vendored ]; then
  python3 "$HERE/../stage.py" "$W/proj" "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d=pkg:composer/$PN@${PV#v}=$FILE=$W/proj/vendor/$PN/$FILE=\n// socket-patched\n" | sed 's/^/  staged: /'
  bash "$HERE/../undofail/drive.sh" "$REPO" "$W/proj" "COMPOSER_HOME=$COMPOSER_HOME|COMPOSER_ALLOW_SUPERUSER=1" "vendor|--json|--cwd|$W/proj" > "$W/vend.out" 2>&1
  echo "  \$ socket-patch vendor   $(head -1 "$W/vend.out")"; sed -n '/^--stdout--/,/^--stderr--/p' "$W/vend.out" | grep -v '^--' > "$W/vend.json"; show "$W/vend.json"; sed -n '/^--stderr--/,$p' "$W/vend.out" | grep -v '^--\|^$' | head -4 | cut -c1-300 | sed 's/^/    stderr: /'
  lock
  (cd "$W/proj" && rm -rf vendor && composer install > "$W/inst2.log" 2>&1); echo "  \$ rm -rf vendor; composer install: exit $?; installed file: $(grep -q 'socket-patched' "$W/proj/vendor/$PN/$FILE" 2>/dev/null && echo PATCHED || echo upstream-or-absent)"
  audit after
  "$BIN" vex --offline --product pkg:generic/app@1 -O - --cwd "$W/proj" > "$W/vex.json" 2> "$W/vex.err"; echo "  \$ socket-patch vex --offline   exit $?"; show "$W/vex.json"; head -2 "$W/vex.err" | cut -c1-300 | sed 's/^/    stderr: /'
else
  python3 "$HERE/../composer/capi.py" "$PORT" "$PN@${PV#v}" > "$W/api.out" 2>&1 & PID=$!; trap 'kill $PID 2>/dev/null' EXIT; sleep 2
  env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=acme SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME="$W/home" "$BIN" scan --mode hosted --json --yes --cwd "$W/proj" > "$W/scan.json" 2> "$W/scan.err"
  echo "  \$ socket-patch scan --mode hosted --yes   exit $?"; show "$W/scan.json"
  lock
  audit after-hosted
fi
