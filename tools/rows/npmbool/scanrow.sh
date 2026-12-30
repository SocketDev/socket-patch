#!/bin/bash
# scanrow.sh <cli> <npm-bin> <api-port> <label> [<.npmrc line>] [ENV=VAL]
# A real npm project, a hosted scan, then what npm does with the pinned lock:
# the scan's exit and warning codes, the pin's `resolved` after the scan and
# after a plain `npm install`, and a cold `npm ci`.
CLI=$1; NPM=$2; PORT=$3; LABEL=$4; LINE=$5; ENVV=${6:-ROWX=1}
W=$(mktemp -d); cd "$W" || exit 1
unset NPM_CONFIG_USERCONFIG npm_config_userconfig
export HOME="$W/home"; mkdir -p "$HOME"
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
mkdir proj && cd proj
echo '{"name":"p","version":"1.0.0","dependencies":{"is-number":"7.0.0"}}' > package.json
[ -n "$LINE" ] && printf '%s\n' "$LINE" > .npmrc
env "$ENVV" "$NPM" install >/dev/null 2>&1
pin() { node -e 'const l=require("./package-lock.json").packages["node_modules/is-number"]; console.log((l.resolved||"(no resolved)").replace(/^http:\/\/127\.0\.0\.1:\d+/,"<patch>").slice(0,48), (l.integrity||"").slice(0,18))'; }
echo "[$LABEL] lock before:            $(pin)"
env "$ENVV" "$CLI" scan --mode hosted --yes --json --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT > "$W/scan.json" 2> "$W/scan.err"
echo "[$LABEL] scan exit $?  status: $(node -e 'const j=JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")); console.log(j.status, "| warnings:", (j.warnings||[]).map(w=>w.code).join(",")||"none")' "$W/scan.json" 2>&1 | head -3)"
echo "[$LABEL] lock after the scan:    $(pin)"
cp package-lock.json "$W/pinned.lock"
env "$ENVV" "$NPM" install >/dev/null 2>"$W/i.err"; echo "[$LABEL] npm install exit $?;      $(pin)"
rm -rf node_modules; env "$ENVV" npm_config_cache="$W/coldcache" "$NPM" ci >/dev/null 2>"$W/ci.err"; rc=$?
echo "[$LABEL] cold npm ci exit $rc $(grep -o 'EINTEGRITY\|EALLOWREMOTE\|E404' "$W/ci.err" | head -1); installed: $(head -c 22 node_modules/is-number/index.js 2>/dev/null | head -1)"
[ -n "$KEEP" ] && echo "kept: $W" || rm -rf "$W"
