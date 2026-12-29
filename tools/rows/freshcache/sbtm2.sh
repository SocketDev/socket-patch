#!/bin/bash
# sbtm2.sh <cli> <new-work-dir> <sbt-launch.jar> [plain mavenlocal local-first]: gradlem2.sh's question for sbt.
# An sbt build (Java-only, javax.inject:javax.inject:1) on a machine whose ~/.m2 holds the jar (real Maven
# fetched it once) and whose Coursier cache is cold. plain: no Resolver.mavenLocal; mavenlocal:
# `resolvers += Resolver.mavenLocal` (appended after the defaults); local-first: `externalResolvers :=
# Resolver.mavenLocal +: externalResolvers.value`. An agent record (../mvnlayout/stagejar.py), then `apply`,
# `apply --check` and `vex` BEFORE sbt resolves, the first real `sbt "export Runtime/dependencyClasspath"`
# (online), and the check and `vex` again. The launcher: repo1.maven.org/maven2/org/scala-sbt/sbt-launch/.
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); LAUNCH=$(realpath "$3"); shift 3; ROWS_=${*:-plain mavenlocal local-first}
[ -e "$W" ] && { echo "refusing: $W exists"; exit 2; }
T=$(cd "$(dirname "$0")" && pwd); mkdir -p "$W/warmproj"; SBTV=${SBTV:-1.10.7}
cp "$T/../mvnlayout/pom.xml" "$W/warmproj/" && (cd "$W/warmproj" && mvn -q -B -Dmaven.repo.local="$W/warm" dependency:build-classpath -Dmdep.outputFile=/dev/null > "$W/warm.log" 2>&1)
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
for row in $ROWS_; do
  R=$W/$row; P=$R/app; mkdir -p "$P/project" "$R/home/.m2/repository/javax/inject"
  cp -a "$W/warm/javax/inject/javax.inject" "$R/home/.m2/repository/javax/inject/"
  # SEED=<an earlier row's cs>: sbt's own artifacts from that Coursier cache (Central answers 429 to a burst), javax.inject left out.
  [ -n "${SEED:-}" ] && { cp -a "$SEED" "$R/cs"; find "$R/cs" -depth -path '*javax/inject*' -exec rm -rf {} + 2>/dev/null; }
  case $row in plain) extra="";; mavenlocal) extra='resolvers += Resolver.mavenLocal';; *) extra='externalResolvers := Resolver.mavenLocal +: externalResolvers.value';; esac
  printf 'autoScalaLibrary := false\ncrossPaths := false\nlibraryDependencies += "javax.inject" %% "javax.inject" %% "1"\n%s\n' "$extra" > "$P/build.sbt"
  printf 'sbt.version=%s\n' "$SBTV" > "$P/project/build.properties"; git init -q "$P"
  scp() { (cd "$P" && HOME=$R/home COURSIER_CACHE=$R/cs timeout 900 java -Duser.home="$R/home" -Dsbt.global.base="$R/home/.sbt/1.0" -Dsbt.boot.directory="$W/boot" -Dsbt.ivy.home="$R/home/.ivy2" -Dsbt.server.autostart=false -Dsbt.color=false -jar "$LAUNCH" "export Runtime/dependencyClasspath" < /dev/null > "$R/sbt$1.log" 2>&1; grep -v -e '^\[' -e 'Picked up' "$R/sbt$1.log" | tr ':' '\n' | grep 'javax.inject-1.jar$' | tail -1); }
  reads() { [ -f "$1" ] && echo "${1#$R/} -> $(mark "$1")" || echo "sbt printed no classpath (see the row's sbt<n>.log)"; }
  sp() { (cd "$P" && env -i PATH="$PATH" HOME="$R/home" COURSIER_CACHE="$R/cs" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
  three() {
    local out rc st
    out=$(sp apply --check --offline); rc=$?; echo "  apply --check: exit $rc  $(echo "$out" | tail -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
    out=$(sp vex --offline --product pkg:generic/app@1 --output "$R/vex.json"); rc=$?
    st=$(python3 -c "import json; d=json.load(open('$R/vex.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
    echo "  vex:           exit $rc  $st  $(echo "$out" | grep -v '^Wrote' | head -3 | cut -c1-330 | sed "s|$R/||g" | tr '\n' ' ')"; rm -f "$R/vex.json"; }
  echo "[$row] build.sbt: ${extra:-no Resolver.mavenLocal}; ~/.m2 holds the jar; the Coursier cache is cold"
  python3 "$T/../mvnlayout/stagejar.py" "$P" pkg:maven/javax.inject/javax.inject@1 "$R/home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar" > /dev/null
  out=$(sp apply --offline); rc=$?; echo "  apply:         exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning|Note|not installed|skipp' | head -4 | cut -c1-420 | sed "s|$R/||g" | tr '\n' ' ')"
  echo "  apply --json:  $(sp apply --offline --json | python3 -c "import json,sys; d=json.load(sys.stdin); print('status', d.get('status'), 'events', [(e.get('action'), e.get('errorCode')) for e in d.get('events', [])], 'warnings', [w.get('code') for w in d.get('warnings', [])])")"
  three
  cp1=$(scp 1); echo "  the first build reads: $(reads "$cp1")"
  for j in $(find "$R/home" "$R/cs" -name 'javax.inject-1.jar' 2>/dev/null | sort); do echo "    copy ${j#$R/}: $(mark "$j")"; done
  three
  out=$(sp apply --offline); rc=$?; echo "  apply again:   exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | cut -c1-300 | sed "s|$R/||g" | tr '\n' ' ')"
  cp2=$(scp 2); echo "  the next build reads: $(reads "$cp2")"
  three
done
