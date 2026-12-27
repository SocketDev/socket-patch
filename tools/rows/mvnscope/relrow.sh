#!/bin/bash
# relrow.sh <name> <git root: repo|app>: an app whose parent pom is a sibling directory reached by <relativePath>
# (never installed, in no <modules>); the parent declares the dependency. The scan runs in app/.
set -u
ROWS=${ROWS:?}; SP=${SP:?}; PORT=${PORT:?}; LOG=${LOG:?}
name=$1; gitroot=$2
R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R/home" "$R/repo/app" "$R/repo/parent"
cat > "$R/repo/parent/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version><packaging>pom</packaging>
  <properties><io.version>2.15.1</io.version></properties>
  <dependencies>
    <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>${io.version}</version></dependency>
  </dependencies>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.0</version></dependency>
  </dependencies></dependencyManagement>
</project>
POM
cat > "$R/repo/app/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version><relativePath>../parent/pom.xml</relativePath></parent>
  <artifactId>app</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>
  </dependencies>
</project>
POM
if [ "$gitroot" = repo ]; then ( cd "$R/repo" && git init -q . ); else ( cd "$R/repo/app" && git init -q . ); fi
MO="-Duser.home=$R/home"
mvncp() { ( cd "$R/repo/app" && HOME=$R/home MAVEN_OPTS="$MO" mvn -q -B "$@" dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>&1 | grep -v 'Picked up' | tail -1 ); }
sp() { ( cd "$R/repo/app" && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$ROWS" NO_PROXY=127.0.0.1,localhost "$SP" "$@" 2>&1 ); }
cp=$(mvncp); echo "build reads:      $(echo "$cp" | tr ':' '\n' | sed "s#$R/home/.m2/repository/##" | tr '\n' ' ')"
echo "cached:           commons-io: $(cd $R/home/.m2/repository/commons-io/commons-io && ls -d */ | tr -d / | tr '\n' ' ') snakeyaml: $(cd $R/home/.m2/repository/org/yaml/snakeyaml && ls -d */ | tr -d / | tr '\n' ' ')"
: > "$LOG"
out=$(sp scan --yes --api-url http://127.0.0.1:$PORT --org test-org --api-token fake); rc=$?
echo "scan: exit $rc     $(echo "$out" | grep -v 'api-token\|Got: fake' | tr '\n' ' ' | cut -c1-300)"
echo "scan asked about: $(grep -o 'pkg:[^"\\]*' "$LOG" | sort -u | grep 'commons-io/commons-io@\|snakeyaml@' | tr '\n' ' ')"
