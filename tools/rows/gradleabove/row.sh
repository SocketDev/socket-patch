#!/bin/bash
# row.sh <cli> <work> [row ...]: an agent record over a Gradle subproject whose settings script sits above the
# repository root. <work>/<row>/outer holds settings.gradle (`dependencyResolutionManagement { repositories {
# mavenLocal(); mavenCentral() } }`, `include 'repo'`); outer/repo holds build.gradle (javax.inject:javax.inject:1)
# and the agent record (../mvnlayout/stagejar.py). The jar is in the row's ~/.m2 alone (real Maven fetched it once
# into <work>/warm). Rows: nogit (no checkout), git-outer (the checkout holds the settings), git-repo (the
# subproject is the checkout: a submodule), git-repo-own (as git-repo, and build.gradle names mavenLocal() itself).
# Gradle's JVM takes user.home from the account, not $HOME, so the build is told the row's ~/.m2/repository with
# -Dmaven.repo.local (the default path for the row's HOME, which is what socket-patch reads).
# BOTH=1: an earlier online build ran before ~/.m2 held the jar, so Gradle's module cache holds a copy as well.
# Prints the jar real Gradle puts on the classpath, what apply, apply --check and vex say, and each copy's state.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); shift 2; ROWS_=${*:-nogit git-outer git-repo git-repo-own}
T=$(cd "$(dirname "$0")" && pwd); mkdir -p "$W"
if [ ! -d "$W/warm" ]; then mkdir -p "$W/warmproj" && cp "$T/../mvnlayout/pom.xml" "$W/warmproj/" && (cd "$W/warmproj" && mvn -q -B -Dmaven.repo.local="$W/warm" dependency:build-classpath -Dmdep.outputFile=/dev/null > "$W/warm.log" 2>&1); fi
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
for row in $ROWS_; do
  R=$W/$row; [ -e "$R" ] && { echo "$R exists"; exit 1; }; P=$R/outer/repo; mkdir -p "$P/src/main/java" "$R/home/.m2/repository/javax/inject"
  cp -a "$W/warm/javax/inject/javax.inject" "$R/home/.m2/repository/javax/inject/"
  printf "dependencyResolutionManagement { repositories { mavenLocal(); mavenCentral() } }\nrootProject.name = 'outer'\ninclude 'repo'\n" > "$R/outer/settings.gradle"
  own=""; [ "$row" = git-repo-own ] && own="repositories { mavenLocal() }"
  printf "plugins { id 'java' }\n%s\ndependencies { implementation 'javax.inject:javax.inject:1' }\ntasks.register('cp') { doLast { configurations.runtimeClasspath.files.each { println it } } }\n" "$own" > "$P/build.gradle"
  [ "$row" = git-repo-own ] && sed -i 's/^dependencyResolutionManagement.*$/dependencyResolutionManagement { repositoriesMode = RepositoriesMode.PREFER_PROJECT; repositories { mavenLocal(); mavenCentral() } }/' "$R/outer/settings.gradle"
  case $row in git-outer) git init -q "$R/outer";; git-repo|git-repo-own) git init -q "$P";; esac
  gcp() { (cd "$P" && HOME=$R/home GRADLE_USER_HOME=$R/home/.gradle timeout 280 gradle -q --offline --no-daemon -Dmaven.repo.local="$R/home/.m2/repository" cp 2>&1 | grep -v 'Picked up' | tail -1); }
  sp() { (cd "$P" && env -i PATH="$PATH" HOME="$R/home" GRADLE_USER_HOME="$R/home/.gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
  if [ "${BOTH:-}" = 1 ]; then # an earlier build, before ~/.m2 held the jar: Gradle's own cache holds a copy too
    mv "$R/home/.m2/repository" "$R/m2-aside"
    (cd "$P" && HOME=$R/home GRADLE_USER_HOME=$R/home/.gradle timeout 280 gradle -q --no-daemon -Dmaven.repo.local="$R/home/.m2/repository" cp > "$R/first-build.log" 2>&1)
    mv "$R/m2-aside" "$R/home/.m2/repository"; fi
  cp1=$(gcp); echo "[$row] the build reads: ${cp1#$R/}"
  python3 "$T/../mvnlayout/stagejar.py" "$P" pkg:maven/javax.inject/javax.inject@1 "$R/home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar" > /dev/null
  out=$(sp apply --offline); rc=$?; echo "  apply:         exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning|not installed|skipp' | head -3 | cut -c1-260 | tr '\n' ' ')"
  out=$(sp apply --check --offline); rc=$?; echo "  apply --check: exit $rc  $(echo "$out" | tail -2 | cut -c1-260 | tr '\n' ' ')"
  out=$(sp vex --offline --product pkg:generic/app@1 --output "$R/vex.json"); rc=$?
  st=$(python3 -c "import json; d=json.load(open('$R/vex.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
  echo "  vex:           exit $rc  $st  $(echo "$out" | grep -v '^Wrote' | head -2 | cut -c1-260 | tr '\n' ' ')"
  cp2=$(gcp); echo "  the build reads: ${cp2#$R/} -> $(mark "$cp2")"
  for j in $(find "$R/home" -name 'javax.inject-1.jar' | sort); do echo "  copy ${j#$R/}: $(mark "$j")"; done
done
