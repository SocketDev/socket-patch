#!/bin/bash
# telrows.sh <cli> <base project> <sink url> <sink log>: each documented way
# to turn telemetry off (and the values documented as "not off"), per
# command; prints how many telemetry posts the sink saw.
BIN=$1; BASE=$2; SINK=$3; LOG=$4; W=$(dirname "$LOG"); mkdir -p "$W/home"
row() { want=$1; ev=$2; fl=$3; shift 3
  rm -rf "$W/run" "$W/upd"; cp -a "$BASE" "$W/run"; : > "$LOG"
  ( cd "$W/run" && env -u SOCKET_TELEMETRY_DISABLED -u SOCKET_NO_UPDATE_CHECK -u DO_NOT_TRACK -u CI -u GITHUB_ACTIONS -u CLAUDECODE -u VITEST \
      HOME="$W/home" SOCKET_NO_CONFIG=1 NO_COLOR=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=$SINK SOCKET_PROXY_URL=$SINK SOCKET_PATCH_SERVER_URL=$SINK \
      ${ev:+"$ev"} "$BIN" "$@" $fl > "$W/row.out" 2>&1 < /dev/null )
  sleep 0.4; n=$(grep -c 'telemetry' "$LOG"); ok=OK; { [ "$want" = off ] && [ "$n" != 0 ]; } && ok=SENT-THOUGH-OFF; { [ "$want" = on ] && [ "$n" = 0 ]; } && ok=NOT-SENT-THOUGH-ON
  printf '%-16s %-42s want=%-3s telemetry posts=%s %s\n' "$*" "${ev:-}${fl:+ $fl}" "$want" "$n" "$ok"
}
for cmd in "list" "apply" "rollback --yes" "vex --product pkg:generic/app@1"; do
  row on "" "" $cmd
  for v in 1 true yes on TRUE Yes; do row off "SOCKET_TELEMETRY_DISABLED=$v" "" $cmd; done
  for v in 0 false; do row on "SOCKET_TELEMETRY_DISABLED=$v" "" $cmd; done
  for v in 1 true yes anything; do row off "DO_NOT_TRACK=$v" "" $cmd; done
  for v in 0 false ""; do row on "DO_NOT_TRACK=$v" "" $cmd; done
  for v in 1 true; do row off "SOCKET_PATCH_TELEMETRY_DISABLED=$v" "" $cmd; done
  row off "VITEST=true" "" $cmd; row off "" "--no-telemetry" $cmd
done
