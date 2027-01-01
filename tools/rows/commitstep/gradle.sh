#!/bin/bash
# commitstep.sh <gradle.sh work dir> <cli>: the vendored Gradle project of gradle.sh, committed
# three ways, each cloned fresh and built on an empty Gradle home:
#   step:    what the printed step names, read generously: `.socket/vendor/` and the one
#            changed tracked file (settings.gradle; a Gradle project here has no lockfile)
#   literal: `.socket/vendor/` alone (no file of this project is a lockfile)
#   all:     `git add -A` (the control)
set -u
W=$1; BIN=$2; P=$W/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
mark() { unzip -p "$1" javax/inject/Singleton.class 2>/dev/null | grep -a -q SOCKET-PATCHED && echo PATCHED || echo upstream; }
row() { # row <label> <git add args...>
  local L=$1 C=$W/clone-$1 H=$W/ghc-$1 rc cp out; shift
  rm -rf "$C" "$H" "$W/src-$L"; cp -a "$P" "$W/src-$L"
  ( cd "$W/src-$L" && git add "$@" && git -c user.email=a@b.c -c user.name=a commit -qm vendored ) || { echo "  [$L] commit failed"; return; }
  left=$(cd "$W/src-$L" && git status --short | tr '\n' ' ')
  git clone -q "$W/src-$L" "$C"
  ( cd "$C" && GRADLE_USER_HOME="$H" gradle --no-daemon --console=plain -q resolveDeps > "$W/c-$L.out" 2>&1 ); rc=$?
  cp=$(grep '^CP ' "$W/c-$L.out" | head -1 | sed 's/^CP //'); [ -n "$cp" ] && cp="$(echo "$cp" | sed "s#$C/#<clone>/#; s#$H/#<gradle home>/#") ($(mark "$cp"))" || cp=-
  echo "  [$L] git add $*; left uncommitted: ${left:-nothing}"
  echo "      fresh clone, gradle resolveDeps: exit $rc  $(grep -E 'Could not|> ' "$W/c-$L.out" | head -2 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-330) | the build reads: $cp"
  out=$(cd "$C" && env -i PATH="$PATH" HOME="$W/home-$L" GRADLE_USER_HOME="$H" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" vendor --check --offline 2>&1); rc=$?
  echo "      vendor --check --offline: exit $rc  $(printf '%s\n' "$out" | grep -v '^No SOCKET_API_TOKEN' | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-420)"
  out=$(cd "$C" && env -i PATH="$PATH" HOME="$W/home-$L" GRADLE_USER_HOME="$H" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" vex --offline --product pkg:maven/com.example/app@1.0.0 --output "$W/vex-$L.json" 2>&1); rc=$?
  st=$(python3 -c "import json; d=json.load(open('$W/vex-$L.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
  echo "      vex --offline: exit $rc  $st  $(printf '%s\n' "$out" | grep -v -E '^(No SOCKET_API_TOKEN|Wrote)' | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-420)"
}
row step .socket/vendor settings.gradle
row literal .socket/vendor
row all -A
