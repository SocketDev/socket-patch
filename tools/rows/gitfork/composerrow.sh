#!/bin/bash
# composerrow.sh <work-dir> <cli> <same|changed|registry>: agent mode over a
# Composer package the project takes from a `vcs` repository (a git fork) that
# keeps the Packagist release's name and version (psr/log 3.0.0). `same`: the
# fork holds the published bytes; `changed`: one line more in the patched
# file; `registry`: the control, Packagist's dist with one line edited by hand.
# PORT (default 8613). Refuses a work directory that exists. Needs Packagist.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8613}; PURL=pkg:composer/psr/log@3.0.0; UUID=a3333333-3333-4333-8333-333333333333; KEY=src/LoggerInterface.php
cd "$W"; export COMPOSER_HOME="$W/chome" COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1
mkdir pubproj && (cd pubproj && printf '{"require":{"psr/log":"3.0.0"}}\n' > composer.json && composer install -q --ignore-platform-reqs --prefer-dist >/dev/null 2>&1)
cp pubproj/vendor/psr/log/$KEY before.php; { cat before.php; printf '\n// socket-patched\n'; } > after.php
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID $KEY "$W/before.php" "$W/after.php" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
mkdir fork && cp -a pubproj/vendor/psr/log/. fork/ && (cd fork && git init -q . && git config user.email a@b.c && git config user.name a
  [ "$SHAPE" = changed ] && printf '\n// the fork: one line more\n' >> $KEY
  git add -A && git commit -qm fork && git tag 3.0.0)
mkdir proj && cd proj && git init -q .
case $SHAPE in
  registry) printf '{"name":"acme/app","require":{"psr/log":"3.0.0"}}\n' > composer.json ;;
  *) printf '{"name":"acme/app","repositories":[{"type":"vcs","url":"%s/fork"}],"require":{"psr/log":"3.0.0"}}\n' "$W" > composer.json ;;
esac
composer install -q --ignore-platform-reqs >/dev/null 2>&1; echo "install: exit=$?"
f=vendor/psr/log/$KEY
echo "lock: $(python3 -c 'import json; p=[p for p in json.load(open("composer.lock"))["packages"] if p["name"]=="psr/log"][0]; print(p["version"], "source:", p.get("source",{}).get("url"), "dist:", (p.get("dist") or {}).get("url"))' | cut -c1-260)"
echo "vendor/psr/log/.git: $([ -e vendor/psr/log/.git ] && echo yes || echo no)"
[ "$SHAPE" = registry ] && printf '\n// edited by hand\n' >> "$f"
state() { if cmp -s "$f" "$W/after.php"; then echo patched; elif cmp -s "$f" "$W/before.php"; then echo published; else echo "own bytes"; fi; }
printf 'vendor/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
row() { label=$1; shift; out=$(sp "$@"); code=$?; echo "$label: exit=$code file=[$(state)] $(printf '%s\n' "$out" | grep -m2 -i 'error\|warning\|skip\|mismatch\|does not match\|reinstall\|not installed\|in sync\|not_affected\|applied\|patched' | tr '\n' '|' | cut -c1-360)"; printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
row "scan --mode agent --yes" scan --mode agent --yes
echo "record: $(python3 -c 'import json,sys; m=json.load(open(".socket/manifest.json")); print(list(m.get("patches",{}).keys()))' 2>&1 | tail -1)"
row "apply" apply
row "apply --check" apply --check
row "vex" vex --output "$W/vex.json"
[ -f "$W/vex.json" ] && echo "vex doc: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex.json" 2>&1 | cut -c1-300)"
[ -e vendor/psr/log/.git ] && echo "fork checkout after the run: $(cd vendor/psr/log && git status --short | tr '\n' ' ')"
row "rollback --yes" rollback --yes
