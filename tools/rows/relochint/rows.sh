#!/bin/bash
# rows.sh <work-dir> <cli> <lib|plugin>: the hosted Composer next step
# ("first remove <dir>") followed to the letter, with the real composer.
#   lib      acme/lib, a library under vendor/ (the control)
#   plugin   acme/plugin, a wordpress-plugin composer/installers puts at
#            web/app/plugins/plugin
# The lock entry starts with a git `source` beside its dist, as a Packagist,
# wpackagist or packages.drupal.org entry has; NOSOURCE=1 starts it with a
# dist alone (an artifact or inline `package` repository).
# 1. The first pin. With a `source` the pin drops it, Composer 2 sees the
#    source reference change and reinstalls by itself. Without one nothing
#    Composer compares changes, and the next step names a directory to
#    remove first.
# 2. A newer patch of the pinned release: the entry has no `source` by now,
#    so the dist url alone changes and the next step names a directory.
# 3. That step to the letter. 3b. A second scan. 4. The directory the
#    package is really in removed.
# The stand-in (capi_zip.py) serves each patch's archive, so every
# `composer install` is the real one, and its log counts Composer's
# requests for the patched archive.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); CLI=$2; ROW=$3; HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18451}
mkdir -p "$W/home" "$W/dist"; cd "$W" || exit 1
export COMPOSER_HOME=$W/chome COMPOSER_CACHE_DIR=$W/ccache COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1
case $ROW in lib) NAME=lib; TYPE=library; AT=vendor/acme/lib;; *) NAME=plugin; TYPE=wordpress-plugin; AT=web/app/plugins/plugin;; esac

rm -rf "pkg-$NAME" "row-$ROW"; mkdir -p "pkg-$NAME/src" "row-$ROW"
printf '{"name": "acme/%s", "type": "%s", "version": "1.0.0", "require": {"composer/installers": "^2.0"}}\n' "$NAME" "$TYPE" > "pkg-$NAME/composer.json"
printf '<?php\nfunction helper() { return "PRISTINE"; }\n' > "pkg-$NAME/src/Helper.php"
(cd "pkg-$NAME" && git init -q && git add -A && git -c user.name=t -c user.email=t@example.com commit -qm one \
  && git archive --format=zip -o "$W/dist/$NAME-pristine.zip" HEAD)
REF=$(cd "pkg-$NAME" && git rev-parse HEAD)
cp "pkg-$NAME/src/Helper.php" "dist/$NAME-pristine.php"
for n in 0 1; do
  rm -rf "stage-$n"; mkdir -p "stage-$n/src"; cp "pkg-$NAME/composer.json" "stage-$n/"
  printf '<?php\nfunction helper() { return "PATCHED-%s"; }\n' "$n" > "stage-$n/src/Helper.php"
  cp "stage-$n/src/Helper.php" "dist/$NAME-patched-$n.php"
  (cd "stage-$n" && rm -f "$W/dist/$NAME-patched-$n.zip" && zip -qr "$W/dist/$NAME-patched-$n.zip" .)
done

python3 - "$W" "$ROW" "$NAME" "$TYPE" "$REF" <<'PY'
import json, sys
w, row, name, typ, ref = sys.argv[1:]
pkg = {"name": f"acme/{name}", "version": "1.0.0", "type": typ,
       "require": {"composer/installers": "^2.0"},
       "dist": {"type": "zip", "url": f"file://{w}/dist/{name}-pristine.zip", "reference": ref}}
import os
if not os.environ.get("NOSOURCE"):
    pkg["source"] = {"type": "git", "url": f"file://{w}/pkg-{name}", "reference": ref}
doc = {"name": "t/app",
       "repositories": [{"type": "package", "package": pkg}],
       "require": {"composer/installers": "^2.3", f"acme/{name}": "1.0.0"},
       "extra": {"installer-paths": {"web/app/plugins/{$name}/": ["type:wordpress-plugin"]}},
       "config": {"allow-plugins": {"composer/installers": True}, "secure-http": False,
                  "preferred-install": "dist"}}
open(f"{w}/row-{row}/composer.json", "w").write(json.dumps(doc, indent=4) + "\n")
PY
API=
serve() { # serve <seed>
  [ -n "$API" ] && kill "$API" 2>/dev/null && wait "$API" 2>/dev/null
  CAPI_SEED=$1 CAPI_ALSO=0 CAPI_LOG=$W/capi-$ROW.log CAPI_FILE=src/Helper.php CAPI_ZIP=$W/dist/$NAME-patched-$1.zip \
    CAPI_BEFORE=$W/dist/$NAME-pristine.php CAPI_AFTER=$W/dist/$NAME-patched-$1.php \
    python3 "$HERE/capi_zip.py" "$PORT" "acme/$NAME@1.0.0" > "capi-$ROW.out" 2>&1 &
  API=$!; sleep 1
}
trap '[ -n "$API" ] && kill $API 2>/dev/null' EXIT
sp() { env -u CI SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=sktsec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_api \
  SOCKET_ORG_SLUG=acme SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1 \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME=$W/home "$CLI" "$@" --cwd "$W/row-$ROW"; }
ci() { : > "capi-$ROW.log"
  (cd "row-$ROW" && composer install 2>&1 | grep -i 'Nothing to install\|Installing\|Upgrading\|Removing\|could not be downloaded\|Downloading\|error' | sed 's/^/    /' | cut -c1-200)
  echo "    requests for the patched archive: $(grep -c 'GET /patch/composer/' "capi-$ROW.log"); the installed file: $(grep -o 'PRISTINE\|PATCHED-[01]' "row-$ROW/$AT/src/Helper.php" 2>/dev/null || echo '(gone)')"; }
entry() { python3 -c "
import json; d = json.load(open('row-$ROW/composer.lock'))
p = [p for p in d['packages'] if p['name'] == 'acme/$NAME'][0]
print('    lock entry: source', 'source' in p, '| dist', p['dist']['url'].split('/')[2] if p['dist']['url'].startswith('http') else 'file', p['dist']['url'].rsplit('/', 2)[-2][:8] if p['dist']['url'].startswith('http') else '')"; }
vex() { sp vex --product pkg:generic/app@1 -O "$W/vex-$ROW.json" > "vexout-$ROW.txt" 2>&1; echo "    vex exit=$?: $(grep -v '^$' "vexout-$ROW.txt" | head -4 | cut -c1-400 | tr '\n' ' ')"
  python3 -c "
import json
try:
    d = json.load(open('$W/vex-$ROW.json')); print('    statements:', [(s.get('status'), [p.get('@id') for p in s.get('products', [])][:1]) for s in d.get('statements', [])])
except Exception as e: print('    no document:', e)"; rm -f "$W/vex-$ROW.json"; }
named() { grep -o 'first remove [^ ]*/[^ <]*' "$1" | head -1 | sed 's/first remove //'; }

echo "################ $ROW${NOSOURCE:+, dist only}: composer install"; ci; entry
serve 0
echo "---------------- 1. scan --mode hosted (the first patch)"
sp scan --mode hosted --yes > "scan1-$ROW.txt" 2>&1; echo "    scan exit=$?"; grep 'Reinstall\|Switched\|Updated\|Warning' "scan1-$ROW.txt" | sed 's/^/    /' | cut -c1-500; entry
N=$(named "scan1-$ROW.txt")
echo "    the next step to the letter: remove '${N:-(nothing named)}' (exists: $([ -n "$N" ] && [ -e "row-$ROW/$N" ] && echo yes || echo no)), composer install"
[ -n "$N" ] && rm -rf "row-$ROW/$N"; ci; vex
if ! grep -q PATCHED-0 "row-$ROW/$AT/src/Helper.php" 2>/dev/null; then
  echo "    the directory the package is in ($AT) removed, composer install"; rm -rf "row-$ROW/$AT"; ci; vex
fi
serve 1
echo "---------------- 2. a newer patch is published; scan --mode hosted"
sp scan --mode hosted --yes > "scan2-$ROW.txt" 2>&1; echo "    scan exit=$?"; grep -v '^$' "scan2-$ROW.txt" | sed 's/^/    /' | cut -c1-600; entry
N=$(named "scan2-$ROW.txt")
echo "---------------- 3. the next step to the letter: remove '${N:-(nothing named)}' (exists: $([ -n "$N" ] && [ -e "row-$ROW/$N" ] && echo yes || echo no)), composer install"
[ -n "$N" ] && rm -rf "row-$ROW/$N"; ci; vex
echo "---------------- 3b. scan --mode hosted again (what a second run, or a teammate after a pull, is told)"
sp scan --mode hosted --yes > "scan3-$ROW.txt" 2>&1; echo "    scan exit=$?"; grep -v '^$' "scan3-$ROW.txt" | sed 's/^/    /' | cut -c1-600
echo "---------------- 4. the directory the package is in ($AT) removed, composer install"
rm -rf "row-$ROW/$AT"; ci; vex
