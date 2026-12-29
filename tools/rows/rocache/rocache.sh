#!/bin/bash
# rocache.sh <cli> <new-work-dir> <stagejar.py> [patched unpatched]: real Gradle with a read-only
# dependency cache (GRADLE_RO_DEP_CACHE), built the way Gradle's manual says: a copy of a user home's
# caches/modules-2 without its *.lock files and gc.properties.
# patched: machine A builds, takes an agent patch (`apply --offline` over a staged record), and the
#   read-only cache is copied from A's patched home: the end state of the remedy `apply` prints.
# unpatched (the control): the read-only cache is copied before the patch.
# Machine B has an empty Gradle user home and reads the cache through GRADLE_RO_DEP_CACHE: `apply`,
# `apply --check`, `vex`, then a real offline build that prints the jar on its runtime classpath.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); STAGE=$(realpath "$3"); shift 3; ROWS_=${*:-patched unpatched}
[ -e "$W" ] && { echo "refusing: $W exists"; exit 2; }
mkdir -p "$W"
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
for row in $ROWS_; do
  R=$W/$row; P=$R/app; A=$R/homeA; B=$R/homeB; RO=$R/ro; mkdir -p "$P/src/main/java" "$A" "$B" "$RO"
  printf "rootProject.name = 'app'\n" > "$P/settings.gradle"
  printf "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { implementation 'javax.inject:javax.inject:1' }\ntasks.register('cp') { doLast { configurations.runtimeClasspath.files.each { println it } } }\n" > "$P/build.gradle"
  git init -q "$P"
  gcp() { local home=$1; shift; (cd "$P" && HOME=$home GRADLE_USER_HOME=$home/.gradle timeout 280 gradle -q --no-daemon "$@" cp 2>&1 | grep -v 'Picked up' | tail -1); }
  sp() { local home=$1; shift; (cd "$P" && env -i PATH="$PATH" HOME="$home" GRADLE_USER_HOME="$home/.gradle" ${USE_RO:+GRADLE_RO_DEP_CACHE="$RO"} SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
  three() {
    local home=$1 out rc st
    out=$(sp "$home" apply --check --offline); rc=$?; echo "  apply --check: exit $rc  $(echo "$out" | tail -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
    out=$(sp "$home" vex --offline --product pkg:generic/app@1 --output "$R/vex.json"); rc=$?
    st=$(python3 -I -c "import json; d=json.load(open('$R/vex.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
    echo "  vex:           exit $rc  $st  $(echo "$out" | grep -v '^Wrote' | head -3 | cut -c1-330 | sed "s|$R/||g" | tr '\n' ' ')"; rm -f "$R/vex.json"; }
  echo "[$row] machine A: a first build, an agent patch; the read-only cache is A's caches/modules-2 copied $( [ $row = patched ] && echo after || echo before ) the patch"
  USE_RO=
  jarA=$(gcp "$A"); echo "  A's build reads: ${jarA#$R/} -> $(mark "$jarA")"
  python3 -I "$STAGE" "$P" pkg:maven/javax.inject/javax.inject@1 "$jarA" > /dev/null
  mkro() { cp -a "$A/.gradle/caches/modules-2" "$RO/"; find "$RO" -name '*.lock' -delete; rm -f "$RO/modules-2/gc.properties"; }
  [ $row = unpatched ] && mkro
  out=$(sp "$A" apply --offline); rc=$?; echo "  A: apply:      exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
  [ $row = patched ] && mkro
  for j in $(find "$RO" -name 'javax.inject-1.jar' | sort); do echo "    read-only copy ${j#$R/}: $(mark "$j")"; done
  echo "  machine B: an empty Gradle user home, GRADLE_RO_DEP_CACHE=ro"
  USE_RO=1
  for n in 1 2; do out=$(sp "$B" apply --offline); rc=$?; echo "  B: apply #$n:   exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | cut -c1-420 | sed "s|$R/||g" | tr '\n' ' ')"; done
  echo "  B: apply --json: $(sp "$B" apply --offline --json | python3 -I -c "import json,sys; d=json.load(sys.stdin); print('status', d.get('status'), 'events', [(e.get('action'), e.get('errorCode')) for e in d.get('events', [])], 'warnings', [w.get('code') for w in d.get('warnings', [])])")"
  three "$B"
  jarB=$(cd "$P" && HOME=$B GRADLE_USER_HOME=$B/.gradle GRADLE_RO_DEP_CACHE=$RO timeout 280 gradle -q --no-daemon --offline cp 2>&1 | grep -v 'Picked up' | tail -1)
  echo "  B's offline build reads: ${jarB#$R/} -> $(mark "$jarB")"
  for j in $(find "$B" -name 'javax.inject-1.jar' | sort); do echo "    copy in B's home ${j#$R/}: $(mark "$j")"; done
  out=$(sp "$B" apply --offline); rc=$?; echo "  B: apply after the build: exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
  three "$B"
done
