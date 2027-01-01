#!/bin/bash
# commitstep_mvn.sh <mvn.sh work dir> <cli>: the vendored Maven project of mvn.sh, committed
# three ways, each cloned fresh and built on a copy of the warm local repository (the plugins
# and the upstream jar):
#   step:    `.socket/vendor/` and the one changed tracked file (pom.xml; Maven has no lockfile)
#   literal: `.socket/vendor/` alone
#   all:     `git add -A` (the control)
set -u
W=$1; BIN=$2; P=$W/proj
mark() { unzip -p "$1" javax/inject/Singleton.class 2>/dev/null | grep -a -q SOCKET-PATCHED && echo PATCHED || echo upstream; }
row() { # row <label> <git add args...>
  local L=$1 C=$W/clone-$1 R=$W/repoc-$1 rc cp out left; shift
  rm -rf "$C" "$R" "$W/src-$L"; cp -a "$P" "$W/src-$L"; cp -a "$W/warm" "$R"
  ( cd "$W/src-$L" && git add "$@" && git -c user.email=a@b.c -c user.name=a commit -qm vendored ) || { echo "  [$L] commit failed"; return; }
  left=$(cd "$W/src-$L" && git status --short | tr '\n' ' ')
  git clone -q "$W/src-$L" "$C"
  ( cd "$C" && HOME=$W/home MAVEN_OPTS="-Duser.home=$W/home" mvn -B -q -Dmaven.repo.local="$R" dependency:build-classpath -Dmdep.outputFile="$W/ccp-$L.txt" > "$W/c-$L.out" 2>&1 ); rc=$?
  cp=$(tr ':' '\n' < "$W/ccp-$L.txt" 2>/dev/null | grep javax.inject | head -1); [ -n "$cp" ] && cp="$(echo "$cp" | sed "s#$C/#<clone>/#; s#$R/#<local repository>/#") ($(mark "$cp"))" || cp=-
  echo "  [$L] git add $*; left uncommitted: ${left:-nothing}"
  echo "      fresh clone, mvn dependency:build-classpath: exit $rc  $(grep -E '^\[ERROR\]' "$W/c-$L.out" | head -1 | sed "s#$W#<work>#g" | cut -c1-330) | the build reads: $cp"
  out=$(cd "$C" && env -i PATH="$PATH" HOME="$W/home" MAVEN_REPO_LOCAL="$R" MAVEN_OPTS="-Duser.home=$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" vendor --check --offline 2>&1); rc=$?
  echo "      vendor --check --offline: exit $rc  $(printf '%s\n' "$out" | grep -v '^No SOCKET_API_TOKEN' | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-420)"
  out=$(cd "$C" && env -i PATH="$PATH" HOME="$W/home" MAVEN_REPO_LOCAL="$R" MAVEN_OPTS="-Duser.home=$W/home" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" vex --offline --product pkg:maven/com.example/app@1.0.0 --output "$W/vex-$L.json" 2>&1); rc=$?
  st=$(python3 -c "import json; d=json.load(open('$W/vex-$L.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
  echo "      vex --offline: exit $rc  $st  $(printf '%s\n' "$out" | grep -v -E '^(No SOCKET_API_TOKEN|Wrote)' | head -2 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-330)"
}
row step .socket/vendor pom.xml
row literal .socket/vendor
row all -A
