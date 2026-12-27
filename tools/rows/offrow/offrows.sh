#!/bin/bash
# offrows.sh <cli> <base project> <sink url> <sink log>: each command under
# each spelling of SOCKET_OFFLINE (and --offline), with every endpoint the
# CLI can call pointed at the sink and telemetry and the update check left
# on; prints the requests the sink saw per row.
BIN=$1; BASE=$2; SINK=$3; LOG=$4; W=$(dirname "$LOG")
row() { # label, env assignment or "", extra flag or "", command...
  label=$1; ev=$2; fl=$3; shift 3
  rm -rf "$W/run" "$W/upd"; cp -a "$BASE" "$W/run"; : > "$LOG"
  ( cd "$W/run" && env -u SOCKET_TELEMETRY_DISABLED -u SOCKET_NO_UPDATE_CHECK -u DO_NOT_TRACK -u CI -u GITHUB_ACTIONS -u CLAUDECODE \
      HOME="$W/home" SOCKET_NO_CONFIG=1 NO_COLOR=1 SOCKET_API_URL=$SINK SOCKET_PROXY_URL=$SINK SOCKET_UPDATE_BASE_URL=$SINK SOCKET_PATCH_SERVER_URL=$SINK \
      SOCKET_NPM_REGISTRY=$SINK SOCKET_UPDATE_NOTIFIER_FORCE=1 SOCKET_UPDATE_STATE_DIR="$W/upd" $ev "$BIN" "$@" $fl > "$W/row.out" 2>&1 < /dev/null; echo $? > "$W/row.rc" )
  sleep 0.4
  printf '%-28s %-22s exit=%s requests=%s %s\n' "$*" "$label" "$(cat "$W/row.rc")" "$(wc -l < "$LOG")" "$(cut -d' ' -f1,2 "$LOG" | sort | uniq -c | tr -s ' ' | tr '\n' ';' | cut -c1-150)"
}
mkdir -p "$W/home"
for cmd in ${ROWS:-"list" "apply" "apply --check" "vex --product pkg:generic/app@1" "rollback --yes" "repair" "remove ms --yes" "vendor" "scan --yes" "scan --dry-run" "get ms" "show ms"}; do
  row "(online control)" "" "" $cmd
  for v in 1 true yes on TRUE y t Yes; do row "SOCKET_OFFLINE=$v" "SOCKET_OFFLINE=$v" "" $cmd; done
  row "--offline" "" "--offline" $cmd
done
