#!/bin/bash
# lockoff.sh <work-dir> <cli>: Composer's `config.lock: false` beside a
# composer.lock left in the tree (#3004). Real composer, psr/log 3.0.0 from
# Packagist; the dist download is refused here, so Composer clones.
# Rows: `on` (the control), `off` (the setting, the lock left), `nolock`
# (the setting, no lock). Each installs, scans hosted, then runs `vex` and
# `list` on a checkout with no vendor/, the remedy `composer install` (did
# the stand-in see a request for the archive?), and `vex` again.
set -u
W=$1; CLI=$2; HERE=$(cd "$(dirname "$0")" && pwd); PORT=${PORT:-18431}
mkdir -p "$W/home" "$W/base"; cd "$W" || exit 1
export COMPOSER_HOME=$W/chome COMPOSER_CACHE_DIR=$W/ccache COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1
CAPI_LOG=$W/capi.log CAPI_FILE=src/LoggerInterface.php python3 "$HERE/capi.py" "$PORT" psr/log@3.0.0 > capi.out 2>&1 &
API=$!; trap 'kill $API' EXIT; sleep 1
sp() { proj=$1; shift; env -u CI SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=sktsec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_api \
  SOCKET_ORG_SLUG=acme SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1 \
  SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME=$W/home "$CLI" "$@" --cwd "$proj"; }
printf '{\n    "name": "t/app",\n    "require": {"psr/log": "3.0.0"},\n    "config": {"secure-http": false}\n}\n' > base/composer.json
(cd base && composer update --no-install --no-plugins --no-scripts 2>&1 | tail -2)
for row in on off nolock; do
  rm -rf "row-$row"; cp -a base "row-$row"
  if [ "$row" != on ]; then python3 - "row-$row/composer.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["config"]["lock"] = False
open(sys.argv[1], "w").write(json.dumps(d, indent=4) + "\n")
PY
  fi
  [ "$row" = nolock ] && rm "row-$row/composer.lock"
  echo "################ $row: composer install, then scan --mode hosted"
  (cd "row-$row" && composer install --no-plugins --no-scripts 2>&1 | grep -i 'ignored\|No composer.lock\|Installing' | cut -c1-200)
  sp "row-$row" scan --mode hosted --yes 2>&1 | grep -v '^$' | cut -c1-300; echo "scan exit=${PIPESTATUS[0]}"
  [ -f "row-$row/composer.lock" ] && python3 -c "
import json; p = json.load(open('row-$row/composer.lock'))['packages'][0]; print('lock dist:', p['dist']['url'][:80])"
  echo "--- no vendor/: vex, list"; rm -rf "row-$row/vendor"
  sp "row-$row" vex --product pkg:generic/app@1 -O "row-$row/out.vex.json" 2>&1 | grep -v '^$' | cut -c1-200 | head -4; echo "vex exit=${PIPESTATUS[0]}"
  sp "row-$row" list 2>&1 | grep -i 'mode\|no patches' | head -2
  echo "--- the remedy: composer install"; : > capi.log
  (cd "row-$row" && composer install --no-plugins --no-scripts 2>&1 | grep -i 'ignored\|No composer.lock\|Installing\|could not be downloaded' | cut -c1-200)
  echo "requests for the patched archive: $(grep -c '/patch/composer/' capi.log)"
  echo "--- vex after the install"; sp "row-$row" vex --product pkg:generic/app@1 -O - 2>&1 | grep -i 'emitted\|omitting\|error' | cut -c1-200; echo "vex exit=${PIPESTATUS[0]}"
done
