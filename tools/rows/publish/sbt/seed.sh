#!/bin/bash
# Warm a seed for SOCKET_PATCH_SBT_E2E_SEED (boot, ivy2, coursier/v1): one boot of sbt for the
# whole run. Without it every test boots sbt from Maven Central, which answers 429 to the
# second cold boot.
#   seed.sh <seed-dir> <sbtwrap.sh> sbtVersion update
# <seed-dir>/proj holds project/build.properties (sbt.version=1.13.0) and the suite's build
# (autoScalaLibrary and crossPaths off, commons-text 1.10.0). Repeat until it exits 0, with a
# pause between attempts: Coursier keeps what it has.
SEED=$1; WRAP=$2; shift 2
mkdir -p "$SEED"/{coursier/v1,ivy2,boot,home,global}
cd "$SEED/proj" && env -u JAVA_TOOL_OPTIONS -u SBT_OPTS -u JAVA_OPTS HOME="$SEED/home" \
  COURSIER_CACHE="$SEED/coursier/v1" "$WRAP" -Duser.home="$SEED/home" \
  -Dsbt.global.base="$SEED/global" -Dsbt.boot.directory="$SEED/boot" -Dsbt.ivy.home="$SEED/ivy2" \
  -Dsbt.server.autostart=false -batch -no-colors "$@"
