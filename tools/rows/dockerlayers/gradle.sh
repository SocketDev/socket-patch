#!/bin/bash
# gradle.sh <new-work-dir> <repo>: the usual Docker dependency layer of a Gradle project before
# and after `vendor` (#2489's "Not run" line). javax.inject:javax.inject:1 from Central through
# a Gradle home of its own; the record is staged by stagemember.py and `vendor` runs through the
# suites' stand-in for the patch service (../undofail/drive.sh, GRADLE_USER_HOME). The layer is
# `COPY build.gradle settings.gradle ./` alone in an empty directory on an empty Gradle home,
# then two commands Dockerfiles use there: `gradle dependencies` (a report) and a task that
# resolves the runtime classpath (`resolveDeps`); then the same with the other files the run
# wrote copied first.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); REPO=$2; HERE=$(cd "$(dirname "$0")" && pwd)
DRIVE=${DRIVE:-$HERE/../undofail/drive.sh}
mkdir -p "$W/proj" && cd "$W/proj" && git init -q .
printf "rootProject.name = 'app'\n" > settings.gradle
cat > build.gradle <<'G'
plugins { id 'java' }
repositories { mavenCentral() }
dependencies { implementation 'javax.inject:javax.inject:1' }
tasks.register('resolveDeps') { doLast { configurations.runtimeClasspath.files.each { println "CP " + it } } }
G
printf '.gradle/\nbuild/\n' > .gitignore
g() { # g <dir> <gradle home> <args...>: output in $W/g.out, Gradle's exit code returned
  local d=$1 h=$2; shift 2; ( cd "$d" && GRADLE_USER_HOME="$h" gradle --no-daemon --console=plain "$@" > "$W/g.out" 2>&1 ); }
t0=$(date +%s); g "$W/proj" "$W/gh" -q resolveDeps; rc=$?
echo "== $(gradle --version 2>/dev/null | grep '^Gradle'), javax.inject:1; first resolve exit $rc ($(( $(date +%s)-t0 )) s)"
[ $rc = 0 ] || { tail -15 "$W/g.out"; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
n=0
mark() { unzip -p "$1" javax/inject/Singleton.class 2>/dev/null | grep -a -q SOCKET-PATCHED && echo PATCHED || echo upstream; }
layer() { # layer <label> [extra files...]
  n=$((n+1)); local L=$1 K=$W/layer$n rc1 rc2 rep cp; shift
  mkdir -p "$K"; cp build.gradle settings.gradle "$K/"
  for f in "$@"; do mkdir -p "$K/$(dirname "$f")"; cp -a "$f" "$K/$f" || echo "    copy of $f FAILED"; done
  g "$K" "$W/gh$n" -q dependencies --configuration runtimeClasspath; rc1=$?; cp "$W/g.out" "$W/layer$n.dep.log"
  rep=$(grep -E 'javax.inject|FAILED' "$W/g.out" | head -2 | tr '\n' '|' | cut -c1-160)
  g "$K" "$W/gh$n" -q resolveDeps; rc2=$?; cp "$W/g.out" "$W/layer$n.res.log"
  cp=$(grep '^CP ' "$W/g.out" | head -1 | sed 's/^CP //')
  if [ -n "$cp" ]; then cp="$(echo "$cp" | sed "s#$K/#<layer>/#; s#$W/gh$n/#<gradle home>/#") ($(mark "$cp"))"; else cp=-; fi
  printf '  [%s] COPY build.gradle settings.gradle%s\n      gradle dependencies: exit %s  %s\n      gradle resolveDeps:  exit %s  %s | the build reads: %s\n' "$L" "${1:+ and $*}" "$rc1" "$rep" "$rc2" "$(grep -E "Could not|What went wrong|> " "$W/g.out" | head -3 | tr '\n' '|' | sed "s#$W#<work>#g" | cut -c1-420)" "$cp"
}
layer before
jar=$(find "$W/gh/caches/modules-2/files-2.1/javax.inject" -name 'javax.inject-1.jar' | head -1)
echo "  stage: $(python3 "$HERE/stagemember.py" "$W/proj" pkg:maven/javax.inject/javax.inject@1 "$jar" javax/inject/Singleton.class)"
out=$("$DRIVE" "$REPO" "$W/proj" "GRADLE_USER_HOME=$W/gh" "vendor|--offline|--cwd|$W/proj")
printf '%s\n' "$out" > "$W/vendor.log"
echo "  vendor --offline: $(printf '%s\n' "$out" | grep -m1 'SCRATCH exit'); $(printf '%s\n' "$out" | grep -m1 -E 'Vendored|rror' | cut -c1-200); Docker or image in the output: $(printf '%s\n' "$out" | grep -c -i -E 'docker|image'); changed: $(git status --short | tr '\n' ' ')"
layer vendored
extra=$(git status --short | awk '{print $2}' | grep -v -E '^(build.gradle|settings.gradle|\.socket/)$' | sed 's#/$##' | tr '\n' ' ')
[ -n "$extra" ] && layer "vendored+rest" $extra
layer "vendored+rest+.socket/vendor" $extra .socket/vendor
