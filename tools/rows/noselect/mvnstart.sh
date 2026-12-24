#!/bin/bash
# mvnstart.sh <cli> <work-dir> <api-url> <maven-home>...
# The project of mvnheal.py with the config releases up to 5.1.0 wrote.
# For each Maven: `mvn -f <project>/pom.xml -q -o help:evaluate`-free start
# check (`mvn -f … --version` reads maven.config and interpolates it) from
# outside the project: before a scan, after `scan --mode hosted` in human
# mode, and after the same scan with --json.
set -uo pipefail
CLI=$(realpath "$1"); WORK=$(realpath -m "$2"); API=$3; shift 3
HOME_DIR=$WORK/home; mkdir -p "$HOME_DIR/m2"
mk() { rm -rf "$WORK/proj"; mkdir -p "$WORK/proj/node_modules/in-proc-scan" "$WORK/proj/.mvn"
  echo '{ "name": "in-proc-scan-test", "version": "0.0.0" }' > "$WORK/proj/package.json"
  echo '{ "name": "in-proc-scan", "version": "1.0.0" }' > "$WORK/proj/node_modules/in-proc-scan/package.json"
  printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>t</groupId>\n  <artifactId>app</artifactId>\n  <version>1</version>\n</project>\n' > "$WORK/proj/pom.xml"
  printf '%s\n' '-Daether.artifactResolver.postProcessor.trustedChecksums=true' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false' \
    '-Daether.trustedChecksumsSource.summaryFile=true' \
    '-Daether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums' \
    '-Daether.trustedChecksumsSource.summaryFile.originAware=false' > "$WORK/proj/.mvn/maven.config"; }
sp() { env -u SOCKET_API_TOKEN HOME="$HOME_DIR" MAVEN_REPO_LOCAL="$HOME_DIR/m2" GRADLE_USER_HOME="$HOME_DIR/gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 \
  "$CLI" scan --mode hosted --yes --cwd "$WORK/proj" --api-url "$API" --org test-org --api-token fake "$@" >/dev/null 2>&1; echo "exit $?"; }
start() { # run from outside the project
  out=$(cd "$WORK" && "$1/bin/mvn" -B -o -q -f proj/pom.xml -Dmaven.repo.local="$HOME_DIR/m2" validate 2>&1); code=$?
  printf '%s' "exit $code"; [ $code -ne 0 ] && printf ' (%s)' "$(printf '%s\n' "$out" | grep -v 'Picked up' | grep -m1 -i 'error\|illegal\|cannot\|not' | cut -c1-200)"; echo; }
for M in "$@"; do M=$(realpath "$M")
  V=$("$M/bin/mvn" -v 2>/dev/null | grep -m1 '^Apache Maven' | cut -d' ' -f3)
  echo "== Maven $V: cd <outside> && mvn -B -o -q -f proj/pom.xml validate"
  mk; echo "  before any scan:                 $(start "$M")"
  mk; echo "  after scan --mode hosted:        scan $(sp); mvn $(start "$M")"
  mk; echo "  after scan --mode hosted --json: scan $(sp --json); mvn $(start "$M")"
done
