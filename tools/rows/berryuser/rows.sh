#!/bin/bash
# rows.sh <cli> <work> <rows-dir> [row ...]: the hosted Yarn berry undo where the registry is a mirror named
# in the USER's settings (L1594; the 12-30 01:40Z entry's "read, not run" line for #3136).
#
# BERRY_JS=<yarn.js of `npm i @yarnpkg/cli-dist@<v>`>. Starts ../hapi.py (the patch service, has-flag@4.0.0)
# on $PORT and ../bunuc/rewritemirror.py (the public registry, tarball URLs re-based on itself) on $MPORT.
# Rows, by where `npmRegistryServer` names the mirror: public (nowhere), project (.yarnrc.yml), home
# (~/.yarnrc.yml), env (YARN_NPM_REGISTRY_SERVER). Each: berry installs supports-color@7.2.0 (has-flag@4.0.0
# under it), a hosted scan pins it, `rollback` (UNDO="remove pkg:npm/has-flag@4.0.0"), then the lock and
# package.json against what berry wrote, how many requests the undo sent the mirror, and
# `yarn install --immutable` from a cold cache. CLOSED=1 runs the undo behind a dead proxy: only loopback
# answers, so the public registry is out of reach and the mirror is not.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); ROWS=$(realpath "$3"); shift 3
: "${BERRY_JS:?yarn.js of @yarnpkg/cli-dist}"
PORT=${PORT:-18631}; MPORT=${MPORT:-18632}; UNDO=${UNDO:-rollback}; CLOSED=${CLOSED:-}
for v in $(env | grep -i -E '^(npm_config_|yarn_)' | cut -d= -f1); do unset "$v"; done
mkdir -p "$W"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
HAPI_BERRY=$BERRY_JS python3 "$ROWS/hapi.py" "$PORT" "$W/hapi.log" has-flag@4.0.0 > "$W/hapi.out" 2>&1 & API=$!
python3 "$ROWS/bunuc/rewritemirror.py" $MPORT "$W/mirror.log" > "$W/mirror.out" 2>&1 & MIR=$!
trap 'kill $API $MIR 2>/dev/null' EXIT
for _ in $(seq 120); do (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 1; done
A="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
BASE='nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n'
M="http://127.0.0.1:$MPORT"
for row in ${*:-public project home env}; do
  R=$W/$row${CLOSED:+-closed}-${UNDO%% *}; rm -rf "$R"; mkdir -p "$R/home" "$R/repo"; P=$R/repo; cd "$P"
  export HOME=$R/home; unset YARN_NPM_REGISTRY_SERVER
  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"supports-color":"7.2.0"}}\n' > package.json; : > yarn.lock
  printf "$BASE" > .yarnrc.yml
  case $row in
    project) printf 'npmRegistryServer: "%s"\n' $M >> .yarnrc.yml ;;
    home)    printf 'npmRegistryServer: "%s"\nunsafeHttpWhitelist: ["127.0.0.1"]\n' $M > "$HOME/.yarnrc.yml" ;;
    env)     export YARN_NPM_REGISTRY_SERVER=$M ;;
  esac
  YARN_ENABLE_IMMUTABLE_INSTALLS=false node "$BERRY_JS" install > "$R/install.log" 2>&1; inst=$?
  cp yarn.lock "$R/berry-wrote.lock"; cp package.json "$R/berry-wrote.json"
  asked_install=$(grep -c has-flag "$W/mirror.log" 2>/dev/null)
  git init -q .; printf 'node_modules\n.yarn\n' > .gitignore; git add -A; git -c user.name=t -c user.email=t@example.invalid commit -qm locked
  "$SP" scan --mode hosted --yes --json $A > "$R/scan.json" 2> "$R/scan.err"; scan=$?
  pinned=$(grep -c "127.0.0.1:$PORT" yarn.lock)
  cp yarn.lock "$R/pinned.lock"; before=$(wc -l < "$W/mirror.log" 2>/dev/null || echo 0)
  if [ -n "$CLOSED" ]; then
    HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 \
      "$SP" $UNDO --yes --json $A > "$R/undo.json" 2> "$R/undo.err"; rc=$?
  else
    "$SP" $UNDO --yes --json $A > "$R/undo.json" 2> "$R/undo.err"; rc=$?
  fi
  after=$(wc -l < "$W/mirror.log" 2>/dev/null || echo 0)
  lock=$(cmp -s yarn.lock "$R/berry-wrote.lock" && echo "byte for byte" || echo "DIFFERS ($(grep -c "127.0.0.1:$PORT" yarn.lock) lines name the patch host)")
  pj=$(cmp -s package.json "$R/berry-wrote.json" && echo "byte for byte" || echo DIFFERS)
  rm -rf node_modules .yarn/cache .yarn/install-state.gz
  node "$BERRY_JS" install --immutable > "$R/immutable.log" 2>&1; imm=$?
  sum=$(python3 - "$R/undo.json" <<'EOF'
import json, sys
try: d = json.load(open(sys.argv[1]))
except Exception as e: print("no json:", e); sys.exit()
codes = sorted({w.get("code", "?") for w in d.get("warnings", [])} | {e.get("errorCode") for e in d.get("events", []) if e.get("errorCode")})
s = d.get("summary") or {}
print("status=%s rolledBack=%s removed=%s failed=%s codes=%s" % (d.get("status"), s.get("rolledBack"), s.get("removed"), s.get("failed"), ",".join(codes)))
for e in d.get("events", []):
    if e.get("error"): print("    error: " + e["error"][:420])
EOF
)
  printf '[%-8s%s] install exit %s (mirror asked for has-flag: %s) | scan exit %s, lock lines on the patch host: %s | %s exit %s | lock: %s | package.json: %s | the undo asked the mirror %s times | immutable install, cold: exit %s\n    %s\n' \
    "$row" "${CLOSED:+ closed}" "$inst" "$asked_install" "$scan" "$pinned" "${UNDO%% *}" "$rc" "$lock" "$pj" "$((after-before))" "$imm" "$sum"
  [ "$imm" != 0 ] && grep -v '^$' "$R/immutable.log" | tail -4 | cut -c1-240 | sed 's/^/    yarn: /'
done
