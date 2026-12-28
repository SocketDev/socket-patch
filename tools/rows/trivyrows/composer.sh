#!/bin/bash
# composer.sh <new-work-dir> <cli> <repo>: the documented `trivy fs --vex socket.vex.json
# --show-suppressed .` over a Composer project. One project on PKG (default firebase/php-jwt@v5.5.1;
# Trivy: CVE-2021-46743), installed by the real Composer; the staged record (../stage.py) carries
# the purl with the bare version, as the crawler's `normalize_version` says patch purls do, and
# claims that advisory (STAGE_VULNS). Rows: before; agent (`apply --offline`); vendored (`vendor`
# through ../undofail/drive.sh, then `rm -rf vendor; composer install`). TRIVY, TRIVY_CACHE as tv.sh.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); REPO=$3; HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/lib.sh"
PKG=${PKG:-firebase/php-jwt@v5.5.1}; PN=${PKG%@*}; PV=${PKG##*@}; FILE=${FILE:-src/JWT.php}
export STAGE_VULNS=${STAGE_VULNS:-'{"GHSA-8xf4-w7qw-pjjw":{"cves":["CVE-2021-46743"],"summary":"s","severity":"high","description":"d"}}'}
export COMPOSER_HOME="$W/chome" COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1 NO_COLOR=1
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
mkdir -p "$W/proj" "$W/home" && cd "$W/proj" && git init -q .
printf '{"name":"acme/app","require":{"%s":"%s"}}\n' "$PN" "$PV" > composer.json; printf '/vendor/\n' > .gitignore
composer install > "$W/inst.log" 2>&1; echo "== $(composer --version | cut -d' ' -f1-3), $("$TRIVY" --version | head -1), $PKG; composer install exit $?"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
lock() { python3 -c "
import json,sys; d=json.load(open(sys.argv[2]+'/composer.lock'))
for p in d['packages']:
    if p['name']==sys.argv[1]: print('  composer.lock:', p['name'], p['version'], 'dist', {k:(v if k!='url' else v[:100]) for k,v in (p.get('dist') or {}).items() if k in ('type','url')})" "$PN" "$1" | sed "s|$W|<W>|g"; }
"$TV" before "$W/proj"; lock "$W/proj"
U=7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d; PURL=pkg:composer/$PN@${PV#v}
cp -a "$W/proj" "$W/agent"
python3 "$HERE/../stage.py" "$W/agent" "$U=$PURL=$FILE=$W/agent/vendor/$PN/$FILE=\n// socket-patched\n" | sed 's/^/  staged: /'
"$BIN" apply --offline --cwd "$W/agent" > "$W/agent.out" 2>&1; echo "== agent: apply --offline exit $?; installed file: $(grep -q 'socket-patched' "$W/agent/vendor/$PN/$FILE" && echo PATCHED || echo upstream)"
after agent "$W/agent"
python3 "$HERE/../stage.py" "$W/proj" "$U=$PURL=$FILE=$W/proj/vendor/$PN/$FILE=\n// socket-patched\n" > /dev/null
bash "$HERE/../undofail/drive.sh" "$REPO" "$W/proj" "COMPOSER_HOME=$COMPOSER_HOME|COMPOSER_ALLOW_SUPERUSER=1" "vendor|--json|--cwd|$W/proj" > "$W/vend.out" 2>&1
echo "== vendored: vendor $(head -1 "$W/vend.out")"; lock "$W/proj"
(cd "$W/proj" && rm -rf vendor && composer install > "$W/inst2.log" 2>&1); echo "  \$ rm -rf vendor; composer install: exit $?; installed file: $(grep -q 'socket-patched' "$W/proj/vendor/$PN/$FILE" 2>/dev/null && echo PATCHED || echo upstream-or-absent)"
after vendored "$W/proj"
