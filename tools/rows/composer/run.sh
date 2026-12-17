#!/bin/bash
# run.sh <label> <project> <subcommand and flags...>: the built binary against the stand-in on $PORT.
: "${ROWS_HOME:?set ROWS_HOME to a work directory that holds sp-main}"
label=$1; proj=$2; shift 2
env -u CI SOCKET_API_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok SOCKET_ORG_SLUG=acme SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT HOME=$ROWS_HOME/home \
  $ROWS_HOME/sp-main "$@" --json --yes --cwd "$proj" > out-$label.json 2> err-$label.txt
echo "[$label] exit $?"
python3 - "$label" <<'PY'
import json,sys
try: d=json.load(open(f"out-{sys.argv[1]}.json"))
except Exception as e: print("  unparsed", e, open(f"out-{sys.argv[1]}.json").read()[:300]); sys.exit()
print("  status:", d.get("status"), "| events:", [(e["action"], e.get("purl"), e.get("errorCode")) for e in d.get("events",[])])
if d.get("error"): print("  error:", d["error"])
for w in d.get("warnings",[]) or []: print("  warning:", w["code"], "|", w["detail"])
PY
