#!/bin/bash
# usage: mirror_row.sh <work-dir> <cli> <global|home|project|packagist> [rollback|remove|dryrun|withdrawn|workaround]
#   env: PORT (patch API, 18461), MPORT (the mirror, 18471), PKG (psr/log), VER (3.0.0), FILE (src/LoggerInterface.php)
# A Composer project whose packages come from a `composer` repository other than
# Packagist (a mirror on loopback that serves its own dists), declared
#   global:    in $COMPOSER_HOME/config.json (with "packagist.org": false), the project's composer.json naming none
#   home:      the same file where Composer looks with COMPOSER_HOME unset (~/.config/composer/config.json)
#   project:   in the project's composer.json (the control the undo refuses)
#   packagist: nowhere (the control on Packagist)
# composer install, a hosted scan, composer install, the undo, then a fresh
# checkout of the lock with a cold cache in a shell where only loopback answers.
# The undo: rollback, remove, dryrun (rollback --dry-run), withdrawn (the stand-in
# restarted with the patch withdrawn, then a hosted scan), workaround (rollback with
# SOCKET_PACKAGIST_URL naming the mirror, which also serves p2/<package>.json).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); CLI=$2; WHERE=$3; UNDO=${4:-rollback}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-18461}; MPORT=${MPORT:-18471}; PKG=${PKG:-psr/log}; VER=${VER:-3.0.0}; FILE=${FILE:-src/LoggerInterface.php}
ROWS=${ROWS:?set ROWS to the tools/rows directory of the ledger}
rm -rf "$W"; mkdir -p "$W/home" "$W/dist" "$W/seed" "$W/mirror/dist" "$W/proj" "$W/stage" "$W/chome"; cd "$W" || exit 1
export COMPOSER_CACHE_DIR=$W/ccache COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1
P=proj; AT=$P/vendor/$PKG
state() { if [ ! -f "$1/vendor/$PKG/$FILE" ]; then echo '(not installed)'; elif grep -q 'socket-patched' "$1/vendor/$PKG/$FILE"; then echo PATCHED; else echo upstream; fi; }
entry() { python3 -c "
import json; d = json.load(open('$1/composer.lock'))
p = [p for p in d['packages'] if p['name'] == '$PKG'][0]
print('    lock entry: dist', p['dist']['url'].split('/')[2], '| dist reference', (p['dist'].get('reference') or '')[:10], '| source', ('source' in p) and p['source']['url'].split('/')[2], '| notification-url', p.get('notification-url'))"; }
# 1. the upstream entry and bytes, from Packagist, to build the mirror from
printf '{"name": "t/seed", "require": {"%s": "%s"}}\n' "$PKG" "$VER" > seed/composer.json
(cd seed && COMPOSER_HOME=$W/seedhome composer install -q 2>"$W/seed.err") || { echo "seed install failed"; tail -3 "$W/seed.err"; exit 1; }
(cd "seed/vendor/$PKG" && zip -qr "$W/mirror/dist/pkg.zip" . -x '.git/*')
python3 - "$W" "$PKG" "$VER" "$MPORT" <<'PY'
import json, sys, hashlib
w, pkg, ver, mport = sys.argv[1:]
lock = json.load(open(f"{w}/seed/composer.lock"))
e = [p for p in lock["packages"] if p["name"] == pkg][0]
e.pop("notification-url", None); e.pop("time", None)
e["dist"] = {"type": "zip", "url": f"http://127.0.0.1:{mport}/dist/pkg.zip", "reference": e["dist"]["reference"],
             "shasum": hashlib.sha1(open(f"{w}/mirror/dist/pkg.zip", "rb").read()).hexdigest()}
json.dump({"packages": {pkg: {e["version"]: e}}}, open(f"{w}/mirror/packages.json", "w"), indent=1)
import os
os.makedirs(os.path.dirname(f"{w}/mirror/p2/{pkg}.json"), exist_ok=True)
json.dump({"packages": {pkg: [e]}}, open(f"{w}/mirror/p2/{pkg}.json", "w"))
PY
(cd mirror && exec python3 -m http.server "$MPORT" --bind 127.0.0.1 > "$W/mirror.log" 2>&1) & MIRROR=$!
REPOS='"repositories": [{"type": "composer", "url": "http://127.0.0.1:'$MPORT'"}, {"packagist.org": false}]'
case $WHERE in
  global)    export COMPOSER_HOME=$W/chome; printf '{"config": {"secure-http": false}, %s}\n' "$REPOS" > chome/config.json
             printf '{"name": "t/app", "require": {"%s": "%s"}, "config": {"secure-http": false}}\n' "$PKG" "$VER" > $P/composer.json;;
  home)      unset COMPOSER_HOME; export HOME=$W/home XDG_CONFIG_HOME=$W/home/.config; mkdir -p $W/home/.config/composer
             printf '{"config": {"secure-http": false}, %s}\n' "$REPOS" > $W/home/.config/composer/config.json
             printf '{"name": "t/app", "require": {"%s": "%s"}, "config": {"secure-http": false}}\n' "$PKG" "$VER" > $P/composer.json;;
  project)   export COMPOSER_HOME=$W/chome
             printf '{"name": "t/app", "require": {"%s": "%s"}, "config": {"secure-http": false}, %s}\n' "$PKG" "$VER" "$REPOS" > $P/composer.json;;
  packagist) export COMPOSER_HOME=$W/chome
             printf '{"name": "t/app", "require": {"%s": "%s"}, "config": {"secure-http": false}}\n' "$PKG" "$VER" > $P/composer.json;;
esac
ci() { local d=$1; shift; (cd "$d" && "$@" composer install > "$W/ci.out" 2>&1; echo $? > "$W/ci.rc")
  grep -i 'Nothing to install\|- Installing\|- Downloading\|could not be downloaded\|Failed to download\|Failed to clone\|Package operations' "$W/ci.out" | sed 's/^/    /' | cut -c1-200 | head -6
  echo "    composer install exit $(cat "$W/ci.rc"); the installed file: $(state "$d")"; }
echo "################ $(composer --version 2>/dev/null | grep -o 'Composer version [0-9.]*') $PKG@$VER; the repository: $WHERE; the undo: $UNDO"
echo "-- composer install"; ci $P env; entry $P; cp $P/composer.lock "$W/lock.orig"
echo "    the mirror was asked for: $(grep -c 'GET /packages.json\|GET /dist/' "$W/mirror.log") files"
cp -r "$AT/." stage/; rm -rf stage/.git; cp "stage/$FILE" "dist/before.php"; printf '\n// socket-patched\n' >> "stage/$FILE"; cp "stage/$FILE" "dist/after.php"
(cd stage && zip -qr "$W/dist/patched.zip" .)
CAPI_LOG=$W/capi.log CAPI_FILE=$FILE CAPI_ZIP=$W/dist/patched.zip CAPI_BEFORE=$W/dist/before.php CAPI_AFTER=$W/dist/after.php \
  python3 "$ROWS/relochint/capi_zip.py" "$PORT" "$PKG@$VER" > "$W/capi.out" 2>&1 &
API=$!; sleep 1; trap 'kill $API $MIRROR 2>/dev/null' EXIT
sp() { env -u CI SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=sktsec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_api \
  SOCKET_ORG_SLUG=acme SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1 NO_COLOR=1 \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME=$W/home "$CLI" "$@" --cwd "$W/$P"; }
echo "-- scan --mode hosted"
sp scan --mode hosted --yes --json > scan.json 2> scan.err; echo "    scan exit=$?"
python3 -c "
import json; e = json.load(open('scan.json'))
print('    status', e.get('status'), {k: v for k, v in (e.get('summary') or {}).items() if v})
for w in e.get('warnings', []): print('    W', w.get('code'), (w.get('detail') or '')[:260])
for ev in e.get('events', []):
    if ev.get('errorCode'): print('    E', ev.get('action'), ev.get('errorCode'), (ev.get('reason') or ev.get('error') or '')[:260])"
entry $P; cp $P/composer.lock "$W/lock.pinned"
echo "-- a fresh checkout of the pinned lock, composer install"
mkdir fresh1 && cp $P/composer.json $P/composer.lock fresh1/ && ci fresh1 env COMPOSER_CACHE_DIR=$W/cc1
echo "-- the undo: $UNDO"
case $UNDO in
  rollback) sp rollback --yes --json > undo.json 2> undo.err;;
  remove) sp remove "pkg:composer/$PKG@$VER" --yes --json > undo.json 2> undo.err;;
  dryrun) sp rollback --yes --dry-run --json > undo.json 2> undo.err;;
  workaround) SOCKET_PACKAGIST_URL=http://127.0.0.1:$MPORT sp rollback --yes --json > undo.json 2> undo.err;;
  withdrawn) kill $API; wait $API 2>/dev/null
    CAPI_NONE=1 CAPI_LOG=$W/capi.log CAPI_FILE=$FILE CAPI_ZIP=$W/dist/patched.zip CAPI_BEFORE=$W/dist/before.php CAPI_AFTER=$W/dist/after.php \
      python3 "$ROWS/relochint/capi_zip.py" "$PORT" "$PKG@$VER" > "$W/capi2.out" 2>&1 &
    API=$!; sleep 1; trap 'kill $API $MIRROR 2>/dev/null' EXIT
    sp scan --mode hosted --yes --json > undo.json 2> undo.err;;
esac
echo "    exit=$?"
python3 -c "
import json; e = json.load(open('undo.json'))
print('    status', e.get('status'), {k: v for k, v in (e.get('summary') or {}).items() if v})
for w in e.get('warnings', []): print('    W', w.get('code'), (w.get('detail') or '')[:300])
for ev in e.get('events', []):
    if ev.get('errorCode') or ev.get('reason'): print('    E', ev.get('action'), ev.get('errorCode'), (ev.get('reason') or ev.get('error') or '')[:300])
if e.get('error'): print('    error', json.dumps(e['error'])[:400])"
entry $P
cmp -s $P/composer.lock "$W/lock.orig" && echo "    composer.lock: byte for byte" || { echo "    composer.lock: DIFFERS from the one Composer wrote"; diff "$W/lock.orig" $P/composer.lock | cut -c1-170 | head -24; }
echo "-- a fresh checkout of the lock after the undo, a cold cache, only loopback answers"
DEAD="env HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost COMPOSER_PROCESS_TIMEOUT=25 GIT_TERMINAL_PROMPT=0"
mkdir fresh2 && cp $P/composer.json $P/composer.lock fresh2/ && ci fresh2 $DEAD COMPOSER_CACHE_DIR=$W/cc2
echo "-- the same for the lock Composer wrote (the control)"
mkdir fresh3 && cp $P/composer.json fresh3/ && cp "$W/lock.orig" fresh3/composer.lock && ci fresh3 $DEAD COMPOSER_CACHE_DIR=$W/cc3
