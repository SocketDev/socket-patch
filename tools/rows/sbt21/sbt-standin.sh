#!/bin/bash
# A stand-in for the sbt runner script, for the repository's real-sbt suites
# (SOCKET_PATCH_SBT_E2E_SBT=<dir>/bin/sbt): answers --script-version, drops the
# runner-only flags, hands -D/-X/-J arguments to the JVM and runs the launcher jar
# named by SBT_STANDIN_LAUNCH (default: sbt-launch.jar beside bin/). The suites scrub
# JAVA_TOOL_OPTIONS, so the session's proxy and trust-store flags are read from the
# file jvm.args beside bin/ (one argument a line; make it from $JAVA_TOOL_OPTIONS).
# A file mirror.properties beside bin/ is given to Coursier (COURSIER_MIRRORS and
# -Dcoursier.mirrors): Maven Central throttles a cold sbt load here, and its
# Google-hosted mirror does not.
here=$(cd "$(dirname "$0")/.." && pwd)
[ "${1:-}" = "--script-version" ] && { echo 1.13.0; exit 0; }
jvm=(); rest=()
[ -f "$here/jvm.args" ] && while IFS= read -r line; do [ -n "$line" ] && jvm+=("$line"); done < "$here/jvm.args"
[ -f "$here/mirror.properties" ] && { export COURSIER_MIRRORS="$here/mirror.properties"; jvm+=("-Dcoursier.mirrors=$here/mirror.properties"); }
for a in "$@"; do
  case "$a" in
    -batch|-no-colors|--server|--client) ;;
    -D*|-X*) jvm+=("$a");;
    -J*) jvm+=("${a#-J}");;
    *) rest+=("$a");;
  esac
done
exec java "${jvm[@]}" -Dsbt.color=false -jar "${SBT_STANDIN_LAUNCH:-$here/sbt-launch.jar}" "${rest[@]}" < /dev/null
