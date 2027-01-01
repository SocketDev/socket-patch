#!/bin/bash
# mvn.sh <new-work-dir> <repo>: the usual Docker dependency layer of a Maven project before and
# after `vendor` (#2489's "Not run" line). javax.inject:javax.inject:1 from Central; the record
# is staged by stagemember.py and `vendor` runs through the suites' stand-in for the patch
# service (../undofail/drive.sh, scratch_drive built in <repo>). The layer is `COPY pom.xml ./`
# alone in an empty directory, then `mvn -B dependency:go-offline` (GOAL) on a copy of a local
# repository that holds the plugins and the upstream jar (the image's empty repository plus
# Central); then the same with the other files the run wrote copied first.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); REPO=$2; HERE=$(cd "$(dirname "$0")" && pwd)
ML=${ML:-$HERE/../mvnlayout}; DRIVE=${DRIVE:-$HERE/../undofail/drive.sh}
GOAL=${GOAL:-dependency:go-offline}
mkdir -p "$W/home" "$W/proj" && cp "$ML/pom.xml" "$W/proj/" && cd "$W/proj" && git init -q .
mvnq() { # mvnq <dir> <repo> <args...>: Maven's output in $W/mvn.out, its own exit code returned
  local d=$1 r=$2; shift 2; ( cd "$d" && HOME=$W/home MAVEN_OPTS="-Duser.home=$W/home" mvn -B -Dmaven.repo.local="$r" "$@" > "$W/mvn.out" 2>&1 ); }
t0=$(date +%s); mvnq "$W/proj" "$W/warm" $GOAL; rc=$?; out=$(cat "$W/mvn.out")
echo "== $(mvn -v 2>/dev/null | head -1 | cut -c1-18), javax.inject:1; warm $GOAL exit $rc ($(( $(date +%s)-t0 )) s)"
[ $rc = 0 ] || { printf '%s\n' "$out" | tail -15; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
n=0
layer() { # layer <label> [extra files...]
  n=$((n+1)); local L=$1 K=$W/layer$n out rc; shift
  mkdir -p "$K"; cp pom.xml "$K/"; cp -a "$W/warm" "$W/repo$n"
  for f in "$@"; do mkdir -p "$K/$(dirname "$f")"; cp -a "$f" "$K/$f" || echo "    copy of $f FAILED"; done
  mvnq "$K" "$W/repo$n" $GOAL; rc=$?; out=$(grep -v "Picked up" "$W/mvn.out")
  cp=-; [ $rc = 0 ] && { mvnq "$K" "$W/repo$n" -q -o dependency:build-classpath -Dmdep.outputFile="$W/cp$n.txt"; cp=$(tr ":" "\n" < "$W/cp$n.txt" | grep javax.inject | head -1); cp="$(echo "$cp" | sed "s#$K/#<layer>/#; s#$W/repo$n/#<local repository>/#") ($(unzip -p "$cp" javax/inject/Singleton.class | grep -a -q SOCKET-PATCHED && echo PATCHED || echo upstream))"; }
  printf '%s\n' "$out" > "$W/layer$n.log"
  printf '  [%s] COPY pom.xml%s; mvn -B %s: exit %s  %s | the build reads: %s\n' "$L" "${1:+ and $*}" "$GOAL" "$rc" "$(printf '%s' "$out" | grep -E '^\[ERROR\]|BUILD' | head -2 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-560)" "$cp"
}
layer before
jar=$(find "$W/warm" -name 'javax.inject-1.jar' | head -1)
echo "  stage: $(python3 "$HERE/stagemember.py" "$W/proj" pkg:maven/javax.inject/javax.inject@1 "$jar" javax/inject/Singleton.class)"
out=$("$DRIVE" "$REPO" "$W/proj" "MAVEN_REPO_LOCAL=$W/warm" "vendor|--offline|--cwd|$W/proj"); 
printf '%s\n' "$out" > "$W/vendor.log"
echo "  vendor --offline: $(printf '%s\n' "$out" | grep -m1 'SCRATCH exit'); $(printf '%s\n' "$out" | grep -m1 -E 'Vendored|rror' | cut -c1-200); Docker or image in the output: $(printf '%s\n' "$out" | grep -c -i -E 'docker|image'); changed: $(git status --short | tr '\n' ' ')"
echo "  the pom's version: $(grep -A1 '<artifactId>javax.inject' pom.xml | tail -1 | tr -d ' '); .mvn/maven.config: $(tr '\n' ' ' < .mvn/maven.config 2>/dev/null | cut -c1-300)"
layer vendored
[ -d .mvn ] && layer "vendored+.mvn" .mvn
[ -d .socket/vendor ] && layer "vendored+.mvn+.socket/vendor" $( [ -d .mvn ] && echo .mvn ) .socket/vendor
