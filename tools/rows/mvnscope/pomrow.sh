#!/bin/bash
# pomrow.sh <name> <pom file> <artifact dir under the repository, e.g. commons-io/commons-io> [.mvn/maven.config line]
# One project, real Maven's classpath for it, then what `scan` asks the patch API about (emptyapi.py on $PORT,
# its log at $LOG). Optional: SETTINGS=<file> is copied to .mvn/settings.xml; MA=<value> is MAVEN_ARGS;
# WARM=<a home directory with .m2> is copied in first and Maven then runs offline (no request to Central).
set -u
ROWS=${ROWS:?}; SP=${SP:?}; PORT=${PORT:?}; LOG=${LOG:?}
name=$1; pom=$2; art=$3; cfg=${4:-}
R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R/home" "$R/proj/.mvn"; cp "$pom" "$R/proj/pom.xml"
off=""; if [ -n "${WARM:-}" ]; then cp -r "$WARM/.m2" "$R/home/"; off="-o"; fi
[ -n "${SETTINGS:-}" ] && cp "$SETTINGS" "$R/proj/.mvn/settings.xml"
( cd "$R/proj" && git init -q . )
MO="-Duser.home=$R/home"
[ -n "$cfg" ] && printf '%s\n' "$cfg" > "$R/proj/.mvn/maven.config"
mvncp() { ( cd "$R/proj" && HOME=$R/home MAVEN_OPTS="$MO" MAVEN_ARGS="${MA:-}" mvn -q -B $off dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>&1 | grep -v 'Picked up' | tail -1 ); }
sp() { ( cd "$R/proj" && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" MAVEN_ARGS="${MA:-}" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$ROWS" NO_PROXY=127.0.0.1,localhost "$SP" "$@" 2>&1 ); }
cp=$(mvncp); echo "build reads:      $(echo "$cp" | tr ':' '\n' | grep "$art" | sed "s#$R/home/.m2/repository/##" | tr '\n' ' ')"
echo "cached:           $(cd $R/home/.m2/repository/$art && ls -d */ | tr -d / | tr '\n' ' ')"
: > "$LOG"
out=$(sp scan --yes --api-url http://127.0.0.1:$PORT --org test-org --api-token fake); rc=$?
echo "scan: exit $rc     $(echo "$out" | grep -v 'api-token\|Got: fake' | tr '\n' ' ' | cut -c1-200)"
g=$(dirname "$art" | tr / .); a=$(basename "$art")
echo "scan asked about: $(grep -o 'pkg:[^"\\]*' "$LOG" | sort -u | grep "pkg:maven/$g/$a@" | tr '\n' ' ')"
