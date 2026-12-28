#!/bin/bash
# composerafter.sh <work-dir> <cli> <vcs|prefer-source|dist>: what real
# Composer does next to a package agent mode patched in place, when Composer
# installed it from source (a git checkout in vendor/): `vcs` a local git
# repository (psr/log 3.0.0 and 3.0.1 tagged), `prefer-source` Packagist's
# psr/log cloned from its git remote, `dist` the control (Packagist's zip).
# Each Composer command runs on a fresh copy of the patched project, with
# --no-interaction (CI) and stdin closed. PORT (default 8614).
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8614}; PURL=pkg:composer/psr/log@3.0.0; UUID=a3333333-3333-4333-8333-333333333333; KEY=src/LoggerInterface.php
cd "$W"; export COMPOSER_HOME="$W/chome" COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1
mkdir pubproj && (cd pubproj && printf '{"require":{"psr/log":"3.0.0"}}\n' > composer.json && composer install -q --ignore-platform-reqs --prefer-dist >/dev/null 2>&1)
cp pubproj/vendor/psr/log/$KEY before.php; { cat before.php; printf '\n// socket-patched\n'; } > after.php
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID $KEY "$W/before.php" "$W/after.php" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$d" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
if [ "$SHAPE" = vcs ]; then
  mkdir fork && cp -a pubproj/vendor/psr/log/. fork/ && (cd fork && git init -q . && git config user.email a@b.c && git config user.name a
    git add -A && git commit -qm r300 && git tag 3.0.0 && printf '\n' >> README.md && git commit -qam r301 && git tag 3.0.1)
fi
mkdir proj && cd proj && git init -q .
case $SHAPE in
  vcs) printf '{"name":"acme/app","repositories":[{"type":"vcs","url":"%s/fork"}],"require":{"psr/log":"3.0.0"}}\n' "$W" > composer.json; composer install -q --ignore-platform-reqs >/dev/null 2>&1 ;;
  prefer-source) printf '{"name":"acme/app","require":{"psr/log":"3.0.0"}}\n' > composer.json; composer install -q --ignore-platform-reqs --prefer-source > "$W/install.log" 2>&1 ;;
  dist) printf '{"name":"acme/app","require":{"psr/log":"3.0.0"}}\n' > composer.json; composer install -q --ignore-platform-reqs --prefer-dist >/dev/null 2>&1 ;;
esac
echo "install: exit=$? vendor/psr/log/.git: $([ -e vendor/psr/log/.git ] && echo yes || echo no) file: $(cmp -s vendor/psr/log/$KEY "$W/before.php" && echo published || echo OTHER)"
printf 'vendor/\n' > .gitignore; git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
out=$(sp "$W/proj" scan --mode agent --yes); echo "scan --mode agent --yes: exit=$? file: $(cmp -s vendor/psr/log/$KEY "$W/after.php" && echo patched || echo NOT-patched)"
printf '%s\n' "$out" | sed -n '/Next steps/,$p' | cut -c1-300
[ -e vendor/psr/log/.git ] && echo "git status in vendor/psr/log: $(cd vendor/psr/log && git status --short | tr '\n' ' ')"
cd "$W"
crow() { label=$1; shift; d="c-$(echo "$label" | tr -c 'a-z0-9\n' '-')"; cp -a proj "$d"; out=$(cd "$d" && "$@" </dev/null 2>&1); code=$?
  f="$d/vendor/psr/log/$KEY"; st=$( [ -f "$f" ] && { cmp -s "$f" after.php && echo patched || { cmp -s "$f" before.php && echo published || echo other; }; } || echo gone)
  echo "$label: exit=$code installed=$(cd "$d" && composer show psr/log --no-ansi 2>/dev/null | grep -m1 '^versions' | tr -s ' ') file=[$st] $(printf '%s\n' "$out" | grep -i -m2 'uncommitted\|modified\|discard\|error\|exception' | tr '\n' '|' | cut -c1-260)"
  printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
crow "composer install (lock unchanged)" composer install --no-interaction --ignore-platform-reqs
crow "composer require psr/log:3.0.1" composer require psr/log:3.0.1 --no-interaction --ignore-platform-reqs
crow "composer update psr/log (range ^3.0)" sh -c 'sed -i "s|\"psr/log\":\"3.0.0\"|\"psr/log\":\"^3.0\"|" composer.json && composer update psr/log --no-interaction --ignore-platform-reqs'
crow "composer reinstall psr/log" composer reinstall psr/log --no-interaction --ignore-platform-reqs
crow "composer remove psr/log" composer remove psr/log --no-interaction --ignore-platform-reqs
crow "rollback, then composer require psr/log:3.0.1" sh -c "env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 '$BIN' rollback --yes --offline >/dev/null 2>&1; composer require psr/log:3.0.1 --no-interaction --ignore-platform-reqs"
