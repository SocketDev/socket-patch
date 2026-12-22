#!/bin/bash
# verify.sh <cli> <work> [row ...]: the dependency-verification refusal over a Gradle subproject whose root
# build sits above the repository root. <work>/<row>/outer holds settings.gradle (mavenCentral(), `include
# 'repo'`) and gradle/verification-metadata.xml, written by real Gradle (`--write-verification-metadata
# sha256`) for javax.inject:javax.inject:1; outer/repo holds build.gradle and the agent record. Rows:
# git-outer (the checkout holds the root build), git-repo (the subproject is the checkout: a submodule).
# Prints the build before the patch, what apply says, and the build after it.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); shift 2; ROWS_=${*:-git-outer git-repo}
T=$(cd "$(dirname "$0")" && pwd); mkdir -p "$W"
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
for row in $ROWS_; do
  R=$W/$row; [ -e "$R" ] && { echo "$R exists"; exit 1; }; P=$R/outer/repo; mkdir -p "$P" "$R/home"
  printf "dependencyResolutionManagement { repositories { mavenCentral() } }\nrootProject.name = 'outer'\ninclude 'repo'\n" > "$R/outer/settings.gradle"
  printf "plugins { id 'java' }\ndependencies { implementation 'javax.inject:javax.inject:1' }\ntasks.register('cp') { doLast { configurations.runtimeClasspath.files.each { println it } } }\n" > "$P/build.gradle"
  case $row in git-outer) git init -q "$R/outer";; git-repo) git init -q "$P";; esac
  g() { (cd "$P" && HOME=$R/home GRADLE_USER_HOME=$R/home/.gradle timeout 280 gradle -q --no-daemon "$@" 2>&1 | grep -v 'Picked up'); }
  sp() { (cd "$P" && env -i PATH="$PATH" HOME="$R/home" GRADLE_USER_HOME="$R/home/.gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
  g --write-verification-metadata sha256 cp > "$R/write.log"
  jar=$(g --offline cp | tail -1); echo "[$row] metadata: $(ls "$R/outer/gradle/" | tr '\n' ' ')| the build before: exit ok, reads ${jar#$R/}"
  python3 "$T/../mvnlayout/stagejar.py" "$P" pkg:maven/javax.inject/javax.inject@1 "$jar" > /dev/null
  out=$(sp apply --offline --json); rc=$?
  echo "  apply:  exit $rc  $(echo "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], [w["code"] for w in d.get("warnings",[])], "applied:", d["summary"]["applied"])')"
  out=$(g --offline cp); echo "  the build after: $(echo "$out" | grep -m1 -i 'verification failed\|BUILD FAILED' || echo ok)  $(echo "$out" | grep -m1 -A3 'Dependency verification failed' | tr '\n' ' ' | cut -c1-260)"
  echo "  the jar: $(mark "$jar")"
done
