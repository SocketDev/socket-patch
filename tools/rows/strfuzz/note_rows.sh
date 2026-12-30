#!/bin/sh
# note_rows.sh <cli> <work> <port>: an npm project pinned by a hosted scan (../hapi.py on
# <port> serving left-pad@1.3.0), then a note in package.json that holds the pin's url after
# each lead; `scan --mode hosted` over each copy. Prints the exit code and the panic line.
CLI="$1"; W="$2"; PORT="$3"
sp() { P="$1"; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost \
  "$CLI" "$@" --cwd "$P" --api-url "http://127.0.0.1:$PORT" --api-token tok --org o \
  --patch-server-url "http://127.0.0.1:$PORT"; }
rm -rf "$W/base" && mkdir -p "$W/base" && cd "$W/base" && npm init -y >/dev/null && npm install --silent left-pad@1.3.0 || exit 1
sp "$W/base" scan --mode hosted --yes >/dev/null 2>&1; echo "pin: exit $?"
URL=$(grep -o "http://127.0.0.1:$PORT/patch[^\"]*" package-lock.json | head -1)
i=0
for lead in 'patch: ' 'パッチ：' '“' 'see→' '🔒' 'é'; do
  i=$((i + 1)); D="$W/n$i"; rm -rf "$D"; cp -r "$W/base" "$D"
  LEAD="$lead" URL="$URL" python3 - "$D/package.json" <<'PY'
import json, os, sys
p = sys.argv[1]; j = json.load(open(p)); j["//"] = os.environ["LEAD"] + os.environ["URL"]
open(p, "w", encoding="utf-8").write(json.dumps(j, indent=2, ensure_ascii=False) + "\n")
PY
  for args in "scan --mode hosted --yes" "scan --mode hosted --yes --json"; do
    sp "$D" $args >"$W/out.txt" 2>"$W/err.txt"; code=$?
    printf '%-10s %-34s exit %-3s stdout %5s bytes  %s\n' "\"$lead\"" "$args" "$code" "$(wc -c <"$W/out.txt")" \
      "$(grep -m1 -o 'panicked at [^,]*' "$W/err.txt")"
  done
done
