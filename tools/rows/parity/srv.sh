#!/bin/bash
# srv.sh <port> <mode> <file of specs>: (re)start wapi.py on <port>, on the
# same address, so a pin of the earlier server is this server's too. The
# pid is in $ROWS_HOME/srv-<port>.pid. Modes:
#   A  a patch and a registry address for each spec
#   B  a newer patch of each (the earlier uuids answer not_found)
#   C  as A with no registry address (the trustLockfile path)
#   D  as A without ms@2.1.3 and has-flag@4.0.0 (their uuids: not_found)
#   E  as B with no registry address
#   W  as A with ms@2.1.3 reported `withdrawn`
: "${ROWS_HOME:?set ROWS_HOME to a work directory}"
here=$(cd "$(dirname "$0")" && pwd)
port=$1; mode=$2; specs=$(cat "$3")
[ -f "$ROWS_HOME/srv-$port.pid" ] && kill "$(cat "$ROWS_HOME/srv-$port.pid")" 2>/dev/null && sleep 0.3
case $mode in
  A) env=();;
  B) env=(HAPI_SEED=1);;
  C) env=(HAPI_NOROUTE=1);;
  D) env=(); specs=$(echo "$specs" | sed 's/ms@2.1.3 *//; s/has-flag@4.0.0 *//');;
  E) env=(HAPI_NOROUTE=1 HAPI_SEED=1);;
  W) env=("HAPI_WITHDRAWN=ms@2.1.3");;
  *) echo "mode?"; exit 2;;
esac
env "${env[@]}" python3 "$here/wapi.py" "$port" "$ROWS_HOME/wapi-$port" $specs > "$ROWS_HOME/srv-$port.out" 2>&1 &
echo $! > "$ROWS_HOME/srv-$port.pid"
for i in $(seq 1 150); do
  [ "$(grep -c '^pkg:' "$ROWS_HOME/srv-$port.out")" -ge "$(echo $specs | wc -w)" ] && break; sleep 0.2
done
sleep 0.3
