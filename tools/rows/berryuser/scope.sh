#!/bin/bash
# scope.sh <cli> <work> <rows-dir> <plain|squat> [row ...]: the hosted Yarn berry undo of a package from a
# private scope registry (L1595; the berry twin of #3135's Bun rows).
#
# BERRY_JS=<yarn.js>. Starts ../bunuc/privreg.py on $RPORT (/reg/: @acme-rows/pkg@1.0.0 behind
# `Bearer s3cret`; /npmjs/: the public registry's stand-in, 404 for the package, or with `squat` another
# package of that name and version) and ../hapi.py on $PORT. SOCKET_NPM_REGISTRY names /npmjs/.
# Rows, by where `npmScopes.acme-rows` is declared and how its token is written:
#   project        the project's .yarnrc.yml, the token literal
#   home           ~/.yarnrc.yml, the token literal
#   project-env    the project's .yarnrc.yml, npmAuthToken: "${ACME_TOKEN}" (the usual CI spelling)
#   home-env       ~/.yarnrc.yml, the same
# Each: berry installs, a hosted scan pins, `rollback`, what the undo asked the two registries, the lock
# against the one berry wrote, `yarn install --immutable` from a cold cache.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); ROWS=$(realpath "$3"); KIND=$4; shift 4
: "${BERRY_JS:?yarn.js of @yarnpkg/cli-dist}"
PORT=${PORT:-18643}; RPORT=${RPORT:-18641}; UNDO=${UNDO:-rollback}
for v in $(env | grep -i -E '^(npm_config_|yarn_)' | cut -d= -f1); do unset "$v"; done
mkdir -p "$W"; : > "$W/reg.log"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
python3 "$ROWS/bunuc/privreg.py" $RPORT "$W/reg.log" $([ "$KIND" = squat ] && echo squat) > "$W/reg.out" 2>&1 & REG=$!
printf '@acme-rows:registry=http://127.0.0.1:%s/reg/\n//127.0.0.1:%s/reg/:_authToken=s3cret\n' $RPORT $RPORT > "$W/hapi.npmrc"
sleep 1
mkdir -p "$W/hapihome"   # hapi.py asks berry for the upstream checksum in a project of its own: give that berry the scope
{ printf 'unsafeHttpWhitelist: ["127.0.0.1"]\nnpmScopes:\n  acme-rows:\n    npmRegistryServer: "http://127.0.0.1:%s/reg/"\n    npmAlwaysAuth: true\n    npmAuthToken: s3cret\n' $RPORT; } > "$W/hapihome/.yarnrc.yml"
HOME=$W/hapihome NPM_CONFIG_USERCONFIG=$W/hapi.npmrc HAPI_BERRY=$BERRY_JS python3 "$ROWS/hapi.py" "$PORT" "$W/hapi.log" @acme-rows/pkg@1.0.0 > "$W/hapi.out" 2>&1 & API=$!
trap 'kill $API $REG 2>/dev/null' EXIT
for _ in $(seq 120); do (echo > "/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 1; done
A="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
BASE='nodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n'
scope() { printf 'npmScopes:\n  acme-rows:\n    npmRegistryServer: "http://127.0.0.1:%s/reg/"\n    npmAlwaysAuth: true\n    npmAuthToken: %s\n' $RPORT "$1"; }
asked() { sed -E 's#@acme-rows/pkg#…#' "$1" | sort | uniq -c | awk '{printf "%s×[%s %s %s] ", $1, $2, $3, $4}'; }
for row in ${*:-project home project-env home-env}; do
  R=$W/$KIND-$row-${UNDO%% *}; rm -rf "$R"; mkdir -p "$R/home" "$R/repo"; P=$R/repo; cd "$P"
  export HOME=$R/home SOCKET_NPM_REGISTRY=http://127.0.0.1:$RPORT/npmjs/; unset ACME_TOKEN
  printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"@acme-rows/pkg":"1.0.0"}}\n' > package.json; : > yarn.lock
  printf "$BASE" > .yarnrc.yml
  case $row in
    project)     scope s3cret >> .yarnrc.yml ;;
    home)        { printf 'unsafeHttpWhitelist: ["127.0.0.1"]\n'; scope s3cret; } > "$HOME/.yarnrc.yml" ;;
    project-env) scope '"${ACME_TOKEN}"' >> .yarnrc.yml; export ACME_TOKEN=s3cret ;;
    home-env)    { printf 'unsafeHttpWhitelist: ["127.0.0.1"]\n'; scope '"${ACME_TOKEN}"'; } > "$HOME/.yarnrc.yml"; export ACME_TOKEN=s3cret ;;
  esac
  YARN_ENABLE_IMMUTABLE_INSTALLS=false node "$BERRY_JS" install > "$R/install.log" 2>&1; inst=$?
  cp yarn.lock "$R/berry-wrote.lock"; cp package.json "$R/berry-wrote.json"
  git init -q .; printf 'node_modules\n.yarn\n' > .gitignore; git add -A; git -c user.name=t -c user.email=t@example.invalid commit -qm locked
  "$SP" scan --mode hosted --yes --json $A > "$R/scan.json" 2> "$R/scan.err"; scan=$?
  pinned=$(grep -c "127.0.0.1:$PORT" yarn.lock); : > "$W/reg.log"
  "$SP" $UNDO --yes --json $A > "$R/undo.json" 2> "$R/undo.err"; rc=$?
  cp "$W/reg.log" "$R/undo-asked.log"
  lock=$(cmp -s yarn.lock "$R/berry-wrote.lock" && echo "byte for byte" || echo "DIFFERS ($(grep -c "127.0.0.1:$PORT" yarn.lock) lines name the patch host)")
  rm -rf node_modules .yarn/cache .yarn/install-state.gz
  node "$BERRY_JS" install --immutable > "$R/immutable.log" 2>&1; imm=$?
  sum=$(python3 - "$R/undo.json" <<'EOF'
import json, sys
try: d = json.load(open(sys.argv[1]))
except Exception as e: print("no json:", e); sys.exit()
codes = sorted({w.get("code", "?") for w in d.get("warnings", [])} | {e.get("errorCode") for e in d.get("events", []) if e.get("errorCode")})
s = d.get("summary") or {}
print("status=%s rolledBack=%s failed=%s codes=%s" % (d.get("status"), s.get("rolledBack"), s.get("failed"), ",".join(codes)))
for e in d.get("events", []):
    if e.get("error"): print("    error: " + e["error"][:520])
for w in d.get("warnings", []):
    if w.get("code") != "reinstall_required": print("    warning %s: %s" % (w.get("code"), (w.get("detail") or w.get("message") or "")[:420]))
EOF
)
  printf '[%-6s %-11s] install exit %s | scan exit %s (lock lines on the patch host: %s) | %s exit %s | lock: %s | immutable install, cold: exit %s\n    the undo asked: %s\n    %s\n' \
    "$KIND" "$row" "$inst" "$scan" "$pinned" "${UNDO%% *}" "$rc" "$lock" "$imm" "$(asked "$R/undo-asked.log")" "$sum"
  [ "$inst" != 0 ] && grep -v '^$' "$R/install.log" | tail -3 | cut -c1-240 | sed 's/^/    yarn install: /'
  [ "$scan" != 0 ] && head -c 600 "$R/scan.json" | sed 's/^/    scan: /'
  [ "$imm" != 0 ] && grep -v '^$' "$R/immutable.log" | tail -4 | cut -c1-240 | sed 's/^/    yarn: /'
done
