#!/bin/bash
# block.sh <new-work-dir> <cli> <rows-dir>: Composer's security blocking (2.9 and later) over a
# lock that holds a release with a live advisory, before and after a hosted scan pins it.
#
# One project (PKG, default firebase/php-jwt v5.5.1, beside psr/log ^3.0), locked and installed
# by the system Composer (2.8, which blocks nothing). Two states: `ctl` (no socket-patch) and
# `hosted` (`scan --mode hosted` against capi.py; the lock only). Each command runs
# on a fresh copy of a state under each Composer in COMPOSERS ("label=command" words), with
# --no-install where it would download. A row prints the exit, the lines that name a block or a
# problem, and where the lock entry's dist points afterwards.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3
PKG=${PKG:-firebase/php-jwt@v5.5.1}; PN=${PKG%@*}; PV=${PKG##*@}; PORT=${PORT:-8791}
export COMPOSER_HOME="$W/chome" COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1 NO_COLOR=1
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
: "${COMPOSERS:?set COMPOSERS to words of label=command}"
mkdir -p "$W/ctl" "$W/home" && cd "$W/ctl" && git init -q .
printf '{"name":"acme/app","require":{"%s":"%s","psr/log":"^3.0"}}\n' "$PN" "$PV" > composer.json; printf '/vendor/\n' > .gitignore
composer install > "$W/inst.log" 2>&1; echo "== base: $(composer --version | cut -d' ' -f1-3); composer install exit $?"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
lock() { python3 - "$1" "$PN" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]+'/composer.lock'))
except Exception as x: print('no lock:', x); sys.exit()
hit=[p for p in d['packages'] if p['name']==sys.argv[2]]
if not hit: print('lock: entry gone'); sys.exit()
p=hit[0]; u=(p.get('dist') or {}).get('url','')
where='PATCH HOST' if '127.0.0.1' in u else ('vendored path' if '.socket/vendor' in u else 'registry')
print('lock: %s %s -> %s%s' % (p['name'], p['version'], where, '' if p.get('source') else ', no source'))
PY
}
cp -a "$W/ctl" "$W/hosted"
python3 "$ROWS/composer/capi.py" "$PORT" "$PN@${PV#v}" > "$W/api.out" 2>&1 & PID=$!; trap 'kill $PID 2>/dev/null' EXIT; sleep 2
env SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=acme SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME="$W/home" \
  "$BIN" scan --mode hosted --json --yes --cwd "$W/hosted" > "$W/scan.json" 2> "$W/scan.err"
echo "== socket-patch scan --mode hosted --yes: exit $?; $(python3 -c "
import json; e=json.load(open('$W/scan.json')); print(e.get('status'), [(v.get('action'), v.get('purl')) for v in e.get('events',[])], [w.get('code') for w in e.get('warnings',[])])" 2>&1 | cut -c1-300); $(lock "$W/hosted")"
(cd "$W/hosted" && git add -A >/dev/null 2>&1 && git -c user.email=a@b.c -c user.name=a commit -qm pinned)
row() { # row <state> <label> <composer command> <args...>
  local state=$1 label=$2 cmd=$3; shift 3
  local d="$W/run/$label-$state-$(echo "$*" | tr -c 'a-zA-Z0-9' '_' | cut -c1-60)"
  mkdir -p "$W/run" && rm -rf "$d" && cp -a "$W/$state" "$d"
  local out rc; out=$(cd "$d" && $cmd "$@" 2>&1); rc=$?; printf '%s\n' "$out" > "$d.log"
  printf '  %-7s %-6s $ composer %-52s exit %s; %s\n' "$label" "$state" "$*" "$rc" "$(lock "$d")"
  printf '%s\n' "$out" | grep -iE 'security|advisor|insecure|block|Problem|not loaded|could not|abandon|Found [0-9]|malware' | grep -v 'No security vulnerability' | head -${LINES_SHOWN:-3} | cut -c1-330 | sed 's/^/                    | /'
}
for c in $COMPOSERS; do
  label=${c%%=*}; cmd=${c#*=}; cmd=${cmd//+/ }
  echo "== $label: $($cmd --version 2>/dev/null | grep -i '^Composer version' | cut -d' ' -f1-3)"
  for state in ctl hosted; do
    row $state $label "$cmd" install --dry-run
    row $state $label "$cmd" require psr/container:^2.0 --no-install
    row $state $label "$cmd" update psr/log --no-install
    row $state $label "$cmd" update --lock --no-install
    row $state $label "$cmd" remove psr/log --no-install
    row $state $label "$cmd" update --no-install "$PN"
    row $state $label "$cmd" update --no-install
    row $state $label "$cmd" update --no-install --no-security-blocking "$PN"
    row $state $label "$cmd" audit --locked
  done
done
