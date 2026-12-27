#!/bin/bash
# modrow.sh <name> <installed: yes|no>: the standard two-pom reactor. The root pom (packaging pom, <modules>svc</modules>)
# declares commons-io for every module and manages snakeyaml; svc/ inherits it by the default relativePath and
# declares snakeyaml without a version. Real Maven builds svc; the scan runs at the root and in svc/.
# `installed yes` runs `mvn install` first, which puts the root pom into the local repository.
set -u
ROWS=${ROWS:?}; SP=${SP:?}; PORT=${PORT:?}; LOG=${LOG:?}
name=$1; inst=$2
R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R/home" "$R/repo/svc"
cat > "$R/repo/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>root</artifactId><version>1.0.0</version><packaging>pom</packaging>
  <modules><module>svc</module></modules>
  <dependencies>
    <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.15.1</version></dependency>
  </dependencies>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.0</version></dependency>
  </dependencies></dependencyManagement>
</project>
POM
cat > "$R/repo/svc/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>com.example</groupId><artifactId>root</artifactId><version>1.0.0</version></parent>
  <artifactId>svc</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>
  </dependencies>
</project>
POM
( cd "$R/repo" && git init -q . )
MO="-Duser.home=$R/home"
mvnin() { ( cd "$R/repo/$1" && shift && HOME=$R/home MAVEN_OPTS="$MO" mvn -q -B "$@" 2>&1 | grep -v 'Picked up' | tail -2 ); }
sp() { ( cd "$R/repo/$1" && shift && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$ROWS" NO_PROXY=127.0.0.1,localhost "$SP" "$@" 2>&1 ); }
[ "$inst" = yes ] && mvnin . install -DskipTests >/dev/null
cp=$(mvnin svc dependency:build-classpath -Dmdep.outputFile=/dev/stdout)
echo "mvn in svc/ reads:      $(echo "$cp" | tr ':' '\n' | sed "s#$R/home/.m2/repository/##" | tr '\n' ' ')"
echo "root pom in ~/.m2:      $([ -f $R/home/.m2/repository/com/example/root/1.0.0/root-1.0.0.pom ] && echo yes || echo no)"
for where in . svc; do
  : > "$LOG"
  out=$(sp $where scan --yes --json --api-url http://127.0.0.1:$PORT --org test-org --api-token fake); rc=$?
  echo "scan in $where: exit $rc  $(echo "$out" | python3 -c 'import json,sys
t=sys.stdin.read()
try:
    d=json.loads(t[t.index("{"):])
    print("scanned",d.get("scannedPackages"),"warnings",[w.get("code") for w in d.get("warnings",[])])
except Exception as e: print("unparsed", t[:200].replace("\n"," "))')"
  echo "   asked about:         $(grep -o 'pkg:[^"\\]*' "$LOG" | sort -u | grep 'commons-io/commons-io@\|snakeyaml@' | tr '\n' ' ')"
done
