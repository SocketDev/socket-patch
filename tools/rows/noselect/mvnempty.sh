#!/bin/bash
# mvnempty.sh <cli> <work-dir> <api-url>
# The stale `.mvn/maven.config` of mvnheal.py in a project whose crawl finds
# no package at all (a pom and nothing installed), and what the commands
# other than a hosted scan do with it.
set -uo pipefail
CLI=$(realpath "$1"); WORK=$(realpath -m "$2"); API=$3
H=$WORK/home; mkdir -p "$H/m2"
mk() { rm -rf "$WORK/proj"; mkdir -p "$WORK/proj/.mvn"
  [ "$1" = crawled ] && { mkdir -p "$WORK/proj/node_modules/in-proc-scan"; echo '{ "name": "in-proc-scan-test", "version": "0.0.0" }' > "$WORK/proj/package.json"
    echo '{ "name": "in-proc-scan", "version": "1.0.0" }' > "$WORK/proj/node_modules/in-proc-scan/package.json"; }
  printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>t</groupId>\n  <artifactId>app</artifactId>\n  <version>1</version>\n</project>\n' > "$WORK/proj/pom.xml"
  printf '%s\n' '-Daether.artifactResolver.postProcessor.trustedChecksums=true' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false' \
    '-Daether.trustedChecksumsSource.summaryFile=true' \
    '-Daether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums' \
    '-Daether.trustedChecksumsSource.summaryFile.originAware=false' > "$WORK/proj/.mvn/maven.config"; }
sp() { env -u SOCKET_API_TOKEN HOME="$H" MAVEN_REPO_LOCAL="$H/m2" GRADLE_USER_HOME="$H/gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 \
  "$CLI" "$@" --cwd "$WORK/proj" --api-url "$API" > "$WORK/out" 2> "$WORK/err"; c=$?
  s=unchanged; grep -q 'maven.multiModuleProjectDirectory' "$WORK/proj/.mvn/maven.config" && s=respelled
  echo "exit $c; the line: $s; said: $( (cat "$WORK/out" "$WORK/err") | grep -v 'api-token\|Got: fake' | tr '\n' ' ' | cut -c1-230)"; }
SCAN="--org test-org --api-token fake --yes"
for layout in crawled empty; do
  echo "== the project: a pom, the stale config, $( [ $layout = crawled ] && echo 'one installed npm package' || echo 'nothing the crawl finds')"
  mk $layout; echo "  scan --mode hosted --json:   $(sp scan --mode hosted --json $SCAN | sed 's/said: .*//')"
  mk $layout; echo "  scan --mode hosted:          $(sp scan --mode hosted $SCAN)"
  mk $layout; echo "  scan (no mode):              $(sp scan $SCAN)"
  mk $layout; echo "  scan --prune:                $(sp scan --prune $SCAN)"
  mk $layout; echo "  repair --offline:            $(sp repair --offline)"
  mk $layout; echo "  repair --offline --json:     $(sp repair --offline --json | sed 's/said: .*//')"
  mk $layout; echo "  rollback --offline:          $(sp rollback --offline --yes)"
  mk $layout; echo "  list:                        $(sp list)"
done
