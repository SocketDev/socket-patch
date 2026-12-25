#!/bin/bash
# usage: composer_warm.sh <work-dir> <cli> [rollback|remove]   env: PORT (18461), PKG (psr/log), VER (3.0.0), FILE (src/LoggerInterface.php)
# A real Packagist package: composer install, the hosted scan, composer install (the patched archive from
# ../relochint/capi_zip.py), the undo, composer install over the vendor/ tree that holds the patched package.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); CLI=$2; UNDO=${3:-rollback}; HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18461}
PKG=${PKG:-psr/log}; VER=${VER:-3.0.0}; FILE=${FILE:-src/LoggerInterface.php}; LEAF=${PKG##*/}
rm -rf "$W/row-$UNDO" "$W/stage"; mkdir -p "$W/home" "$W/dist" "$W/row-$UNDO" "$W/stage"; cd "$W" || exit 1
export COMPOSER_HOME=$W/chome COMPOSER_CACHE_DIR=$W/ccache COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1
P=row-$UNDO; AT=$P/vendor/$PKG
# secure-http off: the stand-in serves the patched archive over http
printf '{"name": "t/app", "require": {"%s": "%s"}, "config": {"secure-http": false}}\n' "$PKG" "$VER" > $P/composer.json
state() { if [ ! -f "$AT/$FILE" ]; then echo '(gone)'; elif grep -q 'socket-patched' "$AT/$FILE"; then echo PATCHED; else echo upstream; fi; }
ci() { : > "$W/capi.log"; (cd $P && composer install 2>&1 | grep -i 'Nothing to install\|- Installing\|Upgrading\|Removing\|could not be downloaded\|error\|Downgrading\|not allow\|Failed\|Package operations' | sed 's/^/    /' | cut -c1-200)
  echo "    requests for the patched archive: $(grep -c 'GET /patch/composer/' "$W/capi.log"); the installed file: $(state)"; }
entry() { python3 -c "
import json; d = json.load(open('$P/composer.lock'))
p = [p for p in d['packages'] if p['name'] == '$PKG'][0]
print('    lock entry: source', ('source' in p) and p['source']['reference'][:10], '| dist', p['dist']['url'].split('/')[2], '| dist reference', (p['dist'].get('reference') or '')[:10])
i = json.load(open('$P/vendor/composer/installed.json'))
q = [q for q in i['packages'] if q['name'] == '$PKG'][0]
print('    installed.json: source', ('source' in q) and q['source']['reference'][:10], '| dist', ('dist' in q) and q['dist']['url'].split('/')[2], '| dist reference', ('dist' in q) and (q['dist'].get('reference') or '')[:10])"; }
echo "################ $(composer --version 2>/dev/null | grep -o 'Composer version [0-9.]*') $PKG@$VER, the undo: $UNDO"
echo "-- composer install"; ci; entry; cp $P/composer.lock "$W/lock.orig"
cp -r "$AT/." stage/; rm -rf stage/.git; cp "stage/$FILE" "dist/before.php"; printf '\n// socket-patched\n' >> "stage/$FILE"; cp "stage/$FILE" "dist/after.php"
(cd stage && rm -f "$W/dist/patched.zip" && zip -qr "$W/dist/patched.zip" .)
CAPI_LOG=$W/capi.log CAPI_FILE=$FILE CAPI_ZIP=$W/dist/patched.zip CAPI_BEFORE=$W/dist/before.php CAPI_AFTER=$W/dist/after.php \
  python3 "$HERE/../relochint/capi_zip.py" "$PORT" "$PKG@$VER" > "$W/capi.out" 2>&1 &
API=$!; sleep 1; trap 'kill $API 2>/dev/null' EXIT
sp() { env -u CI SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=sktsec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_api \
  SOCKET_ORG_SLUG=acme SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1 NO_COLOR=1 \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME=$W/home "$CLI" "$@" --cwd "$W/$P"; }
echo "-- scan --mode hosted"
sp scan --mode hosted --yes > scan.txt 2>&1; echo "    scan exit=$?"; grep 'Reinstall\|Switched\|Updated\|Warning\|rror' scan.txt | sed 's/^/    /' | cut -c1-420
echo "-- composer install"; ci; entry
if [ "$(state)" != PATCHED ]; then echo "-- vendor/$PKG removed, composer install"; rm -rf "$AT"; ci; entry; fi
echo "-- the undo: $UNDO"
case $UNDO in rollback) sp rollback --yes > undo.txt 2>&1;; remove) sp remove "pkg:composer/$PKG@$VER" --yes > undo.txt 2>&1;; esac
echo "    exit=$?"; grep -v '^$' undo.txt | sed 's/^/    /' | cut -c1-420
cmp -s $P/composer.lock "$W/lock.orig" && echo "    composer.lock: byte for byte" || { echo "    composer.lock: DIFFERS"; diff "$W/lock.orig" $P/composer.lock | head -10 | cut -c1-160; }
echo "-- composer install"; ci; entry
echo "-- composer install again"; ci
