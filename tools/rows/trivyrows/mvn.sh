#!/bin/bash
# mvn.sh <new-work-dir> <cli> <repo>: the documented `trivy fs --vex socket.vex.json
# --show-suppressed .` over a Maven project (#2494's open question). One pom on
# org.yaml:snakeyaml:1.33 (Trivy: CVE-2022-1471 and more), real Maven, a home of its own; the
# staged record (../mvnlayout/stagejar.py) claims CVE-2022-1471 (STAGE_VULNS). Rows: before; agent
# (`apply --offline`); vendored (`vendor` through ../undofail/drive.sh, MAVEN_REPO_LOCAL); then a
# second clone built by real Maven from the vendored tree. TRIVY, TRIVY_CACHE as tv.sh.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$(realpath "$2"); REPO=$3; HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/lib.sh"
G=${G:-org.yaml}; A=${A:-snakeyaml}; V=${V:-1.33}
export STAGE_VULNS=${STAGE_VULNS:-'{"GHSA-mjmj-j48q-9wg2":{"cves":["CVE-2022-1471"],"summary":"s","severity":"high","description":"d"}}'}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
mkdir -p "$W/home" "$W/app" && cd "$W/app" && git init -q .
cat > pom.xml <<POM
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>$G</groupId>
      <artifactId>$A</artifactId>
      <version>$V</version>
    </dependency>
  </dependencies>
</project>
POM
M2=$W/home/.m2/repository
mvncp() { ( cd "$1" && HOME=$W/home MAVEN_OPTS="-Duser.home=$W/home" mvn -q -B ${2:-} dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>&1 | grep -v 'Picked up' | tail -1 ); }
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
JAR=$(mvncp "$W/app"); [ -f "$JAR" ] || { echo "no jar: $JAR"; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $(mvn --version 2>/dev/null | grep '^Apache Maven' | cut -d' ' -f1-3), $("$TRIVY" --version | head -1), $G:$A:$V; the build reads ${JAR#$W/}"
export HOME=$W/home
"$TV" before "$W/app"
PURL=pkg:maven/$G/$A@$V
# agent: a home of its own, since apply edits the repository jar in place
cp -a "$W/app" "$W/agent"; cp -a "$W/home" "$W/home-agent"
python3 "$HERE/../mvnlayout/stagejar.py" "$W/agent" $PURL "$W/home-agent/.m2/repository/$(echo $G | tr . /)/$A/$V/$A-$V.jar" > /dev/null
( export HOME=$W/home-agent; cd "$W/agent" && MAVEN_OPTS="-Duser.home=$W/home-agent" "$BIN" apply --offline > "$W/agent.out" 2>&1; echo "== agent: apply --offline exit $?; the jar: $(mark "$W/home-agent/.m2/repository/$(echo $G | tr . /)/$A/$V/$A-$V.jar"); pom.xml changed: $(git status --short pom.xml | wc -l)"
  SPENV="MAVEN_OPTS=-Duser.home=$W/home-agent" after agent "$W/agent" )
# vendored
python3 "$HERE/../mvnlayout/stagejar.py" "$W/app" $PURL "$JAR" > /dev/null
out=$(bash "$HERE/../undofail/drive.sh" "$REPO" "$W/app" "MAVEN_REPO_LOCAL=$M2|HOME=$W/home|MAVEN_OPTS=-Duser.home=$W/home" "vendor|--json|--cwd|$W/app")
echo "== vendored: vendor $(printf '%s\n' "$out" | sed -n 's/^SCRATCH //p'); $(printf '%s\n' "$out" | python3 -c '
import json,sys
raw=sys.stdin.read()
try: e=json.loads(raw[raw.index("{"):raw.rindex("}")+1])
except Exception: print(raw[-300:].replace("\n"," ")); sys.exit()
print(e.get("status"), [(ev.get("action"), ev.get("errorCode")) for ev in e.get("events",[])], [w.get("code") for w in e.get("warnings",[])])')"
echo "  pom.xml: $(cd "$W/app" && git diff -U0 pom.xml | grep '^[+-] ' | tr -s ' ' | tr '\n' '|' | cut -c1-700)"
echo "  files: $(cd "$W/app" && git status --short | grep -v '\.socket/blobs\|manifest.json' | tr -s ' ' | tr '\n' '|' | cut -c1-400)"
J2=$(mvncp "$W/app"); echo "  the build reads ${J2#$W/} -> $(mark "$J2")"
SPENV="MAVEN_OPTS=-Duser.home=$W/home" after vendored "$W/app"
