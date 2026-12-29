#!/bin/bash
# gosame.sh <goclone work dir> <cli>: nothing new on offer (the service still offers the patch
# the project records). What each scan says about the Go module on the fresh clone (<work>/b0,
# made by govendb.sh from goclone.sh's <work>/b) and, as the control, on the machine that
# applied the patch (<work>/a). Every row from a fresh copy; the checks and `vex` after.
set -u
W=$(cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
M=${MOD:-github.com/stretchr/testify}; V=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}; PURL=pkg:golang/$M@$V; PORT=${PORT:-8833}
export GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
GOAPI_SEED=0 python3 "$HERE/goapi.py" $PORT "$W/apis.log" "$PURL" "$FILE" "$W/a/gopath/pkg/mod/$M@$V/$FILE" & APID=$!; sleep 0.8
trap 'kill $APID 2>/dev/null' EXIT
row() { local from=$1; shift; rm -rf "$W/row"; cp -a "$W/$from" "$W/row"; export GOPATH="$W/row/gopath" GOCACHE="$W/row/gocache" HOME="$W/row/home"; P="$W/row/app"
  (cd "$P" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" $API > "$W/s.out" 2> "$W/s.err"); local rc=$?
  echo "  [$from] \$ socket-patch $*   exit $rc"
  if echo "$*" | grep -q -- --json; then python3 - "$W/s.out" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw[raw.index('{'):])
except Exception: print('      '+raw.strip()[-400:]); sys.exit()
print('      status:', e.get('status'), '| summary:', {k:v for k,v in (e.get('summary') or {}).items() if v}, '| events:', [(ev.get('action'), ev.get('errorCode'), (ev.get('reason') or ev.get('error') or '')[:90]) for ev in e.get('events',[])], '| warnings:', [w.get('code') for w in e.get('warnings',[])])
for k in ('vulnerabilities','totals','remaining','leftToPatch','left'):
    if k in e: print('     ', k+':', json.dumps(e[k])[:300])
PY
  else cat "$W/s.out" "$W/s.err" | grep -v -e '^$' -e 'api-token does not look' -e 'Got: tok' | sed "s|$W|<W>|g" | head -${N:-7} | cut -c1-330 | sed 's/^/      /'; fi
  echo "      after: git status: $(cd "$P" && git status --short | wc -l) paths; apply --check: $(cd "$P" && "$BIN" apply --check 2>&1 | tail -1 | cut -c1-80)"; }
for from in b0 a; do
  echo "== $([ $from = a ] && echo "machine A (applied the patch; the upstream module is in its cache)" || echo "machine B (a fresh clone; the module was never in its cache)")"
  row $from scan --mode agent --yes
  row $from scan --yes
  row $from scan --sync --yes
  row $from scan --dry-run
  row $from scan
  row $from scan --mode agent --yes --json
  [ "${SCANS_ONLY:-}" ] && continue
  echo "  -- the same machine, the other commands that apply the recorded patch"
  row $from apply; row $from apply --json; row $from apply --offline
  row $from get "$PURL" --yes; row $from get "$PURL" --yes --json
done
export GOPATH="$W/b0/gopath" GOCACHE="$W/b0/gocache" HOME="$W/b0/home"; cd "$W/b0/app"
echo "== machine B, the same commit: what the other commands say"
"$BIN" apply --check; echo "  \$ apply --check   exit $?"
"$BIN" list 2>&1 | head -6 | cut -c1-200 | sed 's/^/      /'; echo "  \$ list   exit ${PIPESTATUS[0]}"
rm -f "$W/s.vex.json"; "$BIN" vex --product pkg:generic/app@1.0.0 --output "$W/s.vex.json" 2>&1 | sed "s|$W|<W>|g; s/^/      /"; python3 -c "
import json,sys
for s in json.load(open(sys.argv[1])).get('statements',[]): print('      statement:', s.get('status'), s.get('vulnerability',{}).get('name'), (s.get('impact_statement') or '')[:120])" "$W/s.vex.json"
echo "      go run: $(go run ./cmd/app 2>&1 | tail -1); the built file ends: $(tail -c 20 "$(go list -m -f '{{.Dir}}' $M)/$FILE" | tr '\n' ' ')"
