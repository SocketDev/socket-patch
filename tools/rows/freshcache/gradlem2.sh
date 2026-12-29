#!/bin/bash
# gradlem2.sh <cli> <new-work-dir> [central-first local-first]: a Gradle build that declares mavenLocal(),
# on a machine whose ~/.m2 holds the jar (real Maven fetched it once) and whose Gradle cache is cold.
# central-first: `repositories { mavenCentral(); mavenLocal() }`; local-first: the other order (the control).
# EMBED=1: `apply --vex` in place of the plain apply, and the --json warnings of the check, `vex` and `apply`.
# An agent record (../mvnlayout/stagejar.py), then `apply`, `apply --check` and `vex` BEFORE any Gradle
# build, the first real build (online), and the check and `vex` again. Prints the jar the build reads.
# Gradle's JVM takes user.home from the account: the build is told the row's ~/.m2/repository with
# -Dmaven.repo.local, the default path for the row's HOME, which is what socket-patch reads.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); shift 2; ROWS_=${*:-central-first local-first}
[ -e "$W" ] && { echo "refusing: $W exists"; exit 2; }
T=$(cd "$(dirname "$0")" && pwd); mkdir -p "$W/warmproj"
cp "$T/../mvnlayout/pom.xml" "$W/warmproj/" && (cd "$W/warmproj" && mvn -q -B -Dmaven.repo.local="$W/warm" dependency:build-classpath -Dmdep.outputFile=/dev/null > "$W/warm.log" 2>&1)
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
for row in $ROWS_; do
  R=$W/$row; P=$R/app; mkdir -p "$P/src/main/java" "$R/home/.m2/repository/javax/inject"
  cp -a "$W/warm/javax/inject/javax.inject" "$R/home/.m2/repository/javax/inject/"
  case $row in central-first) repos="mavenCentral(); mavenLocal()";; *) repos="mavenLocal(); mavenCentral()";; esac
  printf "rootProject.name = 'app'\n" > "$P/settings.gradle"
  printf "plugins { id 'java' }\nrepositories { %s }\ndependencies { implementation 'javax.inject:javax.inject:1' }\ntasks.register('cp') { doLast { configurations.runtimeClasspath.files.each { println it } } }\n" "$repos" > "$P/build.gradle"
  git init -q "$P"
  gcp() { (cd "$P" && HOME=$R/home GRADLE_USER_HOME=$R/home/.gradle timeout 280 gradle -q --no-daemon -Dmaven.repo.local="$R/home/.m2/repository" cp 2>&1 | grep -v 'Picked up' | tail -1); }
  sp() { (cd "$P" && env -i PATH="$PATH" HOME="$R/home" GRADLE_USER_HOME="$R/home/.gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
  three() {
    local out rc st
    out=$(sp apply --check --offline); rc=$?; echo "  apply --check: exit $rc  $(echo "$out" | tail -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
    out=$(sp vex --offline --product pkg:generic/app@1 --output "$R/vex.json"); rc=$?
    st=$(python3 -c "import json; d=json.load(open('$R/vex.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
    echo "  vex:           exit $rc  $st  $(echo "$out" | grep -v '^Wrote' | head -3 | cut -c1-330 | sed "s|$R/||g" | tr '\n' ' ')"; rm -f "$R/vex.json"; }
  echo "[$row] repositories { $repos }; ~/.m2 holds the jar; the Gradle cache is cold"
  python3 "$T/../mvnlayout/stagejar.py" "$P" pkg:maven/javax.inject/javax.inject@1 "$R/home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar" > /dev/null
  if [ "${EMBED:-}" = 1 ]; then # the one CI step: apply and the document in one command, then each envelope's warnings
    out=$(sp apply --offline --vex "$R/embedded.vex.json" --vex-product pkg:generic/app@1); rc=$?
    st=$(python3 -c "import json; d=json.load(open('$R/embedded.vex.json')); print(','.join(s.get('status','?')+' ('+s.get('impact_statement','')[:40]+')' for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
    echo "  apply --vex:   exit $rc  document: $st  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | cut -c1-200 | sed "s|$R/||g" | tr '\n' ' ')"
    for c in "apply --check --offline" "vex --offline --product pkg:generic/app@1 --output $R/j.vex.json" "apply --offline"; do
      echo "  $(echo "$c" | cut -d' ' -f1-2) --json: $(sp $c --json | python3 -c "import json,sys; d=json.load(sys.stdin); print('status', d.get('status'), 'events', [(e.get('action'), e.get('errorCode')) for e in d.get('events', [])], 'warnings', [w.get('code') for w in d.get('warnings', [])] + [w.get('code') for w in (d.get('vex') or {}).get('warnings', [])])")"; done
  else
  out=$(sp apply --offline); rc=$?; echo "  apply:         exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning|Note|not installed|skipp' | head -4 | cut -c1-420 | sed "s|$R/||g" | tr '\n' ' ')"
  fi
  three
  cp1=$(gcp); echo "  the first build reads: ${cp1#$R/} -> $(mark "$cp1")"
  for j in $(find "$R/home" -name 'javax.inject-1.jar' | sort); do echo "    copy ${j#$R/}: $(mark "$j")"; done
  three
  out=$(sp apply --offline); rc=$?; echo "  apply again:   exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning|Note' | head -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
  cp2=$(gcp); echo "  the next build reads: ${cp2#$R/} -> $(mark "$cp2")"
  three
done
