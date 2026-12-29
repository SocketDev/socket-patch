#!/bin/bash
# mvnclone.sh <new-work-dir> <cli>: ../fmtcopy/cargoclone.sh's question for a jar patched in place.
# Machine A resolves a project on the real javax.inject:javax.inject:1 with a home of its own,
# takes a patch with a real `scan --mode agent --yes` (../fmtcopy/goapi.py, the patched jar is the
# jar plus one member) and commits .socket/. Machine B is a clone with an empty home. Rows on B:
# the checks, `apply`, the scan and `vex` before any mvn command, the build (which downloads the
# jar), the checks and the scan again; the other order on a second clone; then a newer patch.
# Maven takes user.home from the JVM: every mvn and CLI run carries -Duser.home in MAVEN_OPTS.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
PURL=pkg:maven/javax.inject/javax.inject@1; JAR=javax.inject-1.jar; KEY=package/$JAR; PORT=${PORT:-8861}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
machine() { export HOME="$W/$1/h" MAVEN_OPTS="-Duser.home=$W/$1/h"; mkdir -p "$HOME"; P="$W/$1/app"; }
jar() { find "$HOME/.m2" -name "$JAR" 2>/dev/null | head -1; }
mark() { [ -n "$1" ] && [ -f "$1" ] || { echo absent; return; }; unzip -p "$1" SOCKET_PATCHED.txt 2>/dev/null | tr -d '\n' | grep . || echo upstream; }
api() { [ -n "${APID:-}" ] && kill "$APID" 2>/dev/null; GOAPI_AFTER="$W/after$1.jar" GOAPI_SEED=$1 python3 "$HERE/../fmtcopy/goapi.py" $PORT "$W/api.log" "$PURL" "$KEY" "$W/before.jar" & APID=$!; sleep 0.8; }
trap '[ -n "${APID:-}" ] && kill "$APID" 2>/dev/null' EXIT
sp() { (cd "$P" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" > "$W/c.out" 2> "$W/c.err"); local rc=$?
  echo "  \$ socket-patch $(echo "$*" | sed 's| --api-url.*||')   exit $rc"; cat "$W/c.out" "$W/c.err" | grep -v -e '^$' -e 'api-token does not look' -e 'Got: tok' | sed "s|$W|<W>|g" | head -${N:-7} | cut -c1-360 | sed 's/^/      /'; return $rc; }
state() { echo "  [$1] the jar in this machine's ~/.m2: $(mark "$(jar)"); manifest: $(python3 -c "import json;print(json.load(open('$P/.socket/manifest.json'))['patches']['$PURL']['uuid'][:8])" 2>/dev/null || echo none); git status: $(cd "$P" && git status --short | tr '\n' ';')"; }
build() { (cd "$P" && mvn -q -B "$@" compile > "$W/build.log" 2>&1; rc=$?; cp=$(mvn -q -B dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>/dev/null | grep -v 'Picked up' | tail -1)
  echo "  \$ mvn -q -B $* compile   exit $rc; the jar on the classpath: $(mark "$cp")"); }
machine a; mkdir -p "$P/src/main/java"; cd "$P" && git init -q .
cat > pom.xml <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <properties><maven.compiler.source>17</maven.compiler.source><maven.compiler.target>17</maven.compiler.target></properties>
  <dependencies>
    <dependency>
      <groupId>javax.inject</groupId>
      <artifactId>javax.inject</artifactId>
      <version>1</version>
    </dependency>
  </dependencies>
</project>
POM
printf 'import javax.inject.Inject;\npublic class App { @Inject public App() {} }\n' > src/main/java/App.java; printf '/target\n' > .gitignore
mvn -q -B compile > "$W/a.build.log" 2>&1 || { echo "mvn compile failed"; tail -5 "$W/a.build.log"; exit 1; }
cp "$(jar)" "$W/before.jar"; python3 "$HERE/addmember.py" "$W/before.jar" "$W/after0.jar" "patch 1"; python3 "$HERE/addmember.py" "$W/before.jar" "$W/after1.jar" "patch 2"
(git add -A; git -c user.email=a@b.c -c user.name=a commit -qm init) >/dev/null 2>&1; cd "$W"
echo "== $(mvn -v 2>/dev/null | grep '^Apache Maven' | cut -d' ' -f1-3), $PURL"
echo "-- machine A (built the project; the jar is in its ~/.m2): the first patch"
api 0; N=12 sp scan --mode agent --yes $API; (cd "$P" && git add -A; git -c user.email=a@b.c -c user.name=a commit -qm patched) >/dev/null 2>&1; state A; build -o
echo "-- machine B: a fresh clone, an empty home, before any mvn command"
machine b; git clone -q "$W/a/app" "$P"; state B
sp apply --check; N=12 sp apply $API; N=12 sp scan --mode agent --yes $API; N=4 sp vex --product pkg:generic/app@1.0.0 --output "$W/b.vex.json"; state B
echo "-- the build (it downloads the jar)"
build; state B
sp apply --check; N=12 sp scan --mode agent --yes $API; state B; sp apply --check; build -o; N=3 sp vex --product pkg:generic/app@1.0.0 --output "$W/b.vex.json"
echo "-- a second clone: the build first, then apply"
machine b2; git clone -q "$W/a/app" "$P"; build; N=12 sp apply $API; state B2; build -o; sp apply --check
echo "-- the service publishes a newer patch; machine B (the jar patched) scans"
machine b; api 1; N=12 sp scan --mode agent --yes $API; state B; sp apply --check; build -o
