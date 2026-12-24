#!/bin/bash
# mvnoffer.sh <cli> <project-with-left-pad-locked> <work-dir> <hapi-port>
# The control for mvnheal.py: the same stale `.mvn/maven.config` in a project
# where a patch is on offer (left-pad@1.3.0 behind ../hapi.py), so the human
# scan reaches the hosted rewrite.
set -uo pipefail
CLI=$(realpath "$1"); SRC=$(realpath "$2"); WORK=$(realpath -m "$3"); PORT=$4
H=$WORK/home; mkdir -p "$H/m2"
for flags in "" "--json"; do
  rm -rf "$WORK/proj"; cp -r "$SRC" "$WORK/proj"; mkdir -p "$WORK/proj/.mvn"
  printf '<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>t</groupId>\n  <artifactId>app</artifactId>\n  <version>1</version>\n</project>\n' > "$WORK/proj/pom.xml"
  printf '%s\n' '-Daether.artifactResolver.postProcessor.trustedChecksums=true' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.checksumAlgorithms=SHA-256' \
    '-Daether.artifactResolver.postProcessor.trustedChecksums.failIfMissing=false' \
    '-Daether.trustedChecksumsSource.summaryFile=true' \
    '-Daether.trustedChecksumsSource.summaryFile.basedir=${session.rootDirectory}/.mvn/checksums' \
    '-Daether.trustedChecksumsSource.summaryFile.originAware=false' > "$WORK/proj/.mvn/maven.config"
  env -u SOCKET_API_TOKEN HOME="$H" MAVEN_REPO_LOCAL="$H/m2" GRADLE_USER_HOME="$H/gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 \
    "$CLI" scan --mode hosted --yes $flags --cwd "$WORK/proj" --api-url "http://127.0.0.1:$PORT" --patch-server-url "http://127.0.0.1:$PORT" --org o --api-token tok > "$WORK/out" 2> "$WORK/err"; c=$?
  s=unchanged; grep -q 'maven.multiModuleProjectDirectory' "$WORK/proj/.mvn/maven.config" && s=respelled
  echo "scan --mode hosted $flags: exit $c; the line: $s; package-lock.json $(grep -c "127.0.0.1:$PORT" "$WORK/proj/package-lock.json") hosted URL(s)"
  if [ -z "$flags" ]; then grep -v 'api-token\|Got: tok' "$WORK/out" "$WORK/err" | cut -c1-260 | sed 's/^/    /' | head -12
  else python3 - "$WORK/out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for e in d.get("events", []): print("    event", e.get("action"), e.get("errorCode"), e.get("purl"), json.dumps(e.get("details"))[:200])
print("    redirect:", json.dumps(d.get("redirect"))[:300])
for w in d.get("warnings", []): print("    warning", w.get("code"))
PY
  fi
done
