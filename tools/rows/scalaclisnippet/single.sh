#!/usr/bin/env bash
# docs/ecosystems.md, "Single-file runs": after vendoring the directory, pass
# the same-GAV tree explicitly: scala-cli run main.scala -r file://$PWD/.socket/vendor/coursier
# usage: single.sh <scala-cli.jar> <work dir> <patched commons-lang3 jar> <rows...>   rows: d t
# The tree is made by hand in the layout the vendored suite asserts
# (<group path>/<artifact>/<version>/<artifact>-<version>.{jar,pom}).
set -u
JAR=$1; WORK=$2; PJAR=$3; shift 3
export COURSIER_REPOSITORIES="${COURSIER_REPOSITORIES:-https://maven-central.storage-download.googleapis.com/maven2}"
for row in "$@"; do
  dir="$WORK/single-$row"; [ -e "$dir" ] && { echo "row dir exists: $dir" >&2; exit 2; }
  T="$dir/.socket/vendor/coursier/org/apache/commons/commons-lang3/3.11"; mkdir -p "$T"
  cp "$PJAR" "$T/commons-lang3-3.11.jar"
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>org.apache.commons</groupId>\n  <artifactId>commons-lang3</artifactId>\n  <version>3.11</version>\n  <packaging>jar</packaging>\n</project>\n' > "$T/commons-lang3-3.11.pom"
  case "$row" in d) dep=org.apache.commons:commons-lang3:3.11;; t) dep=org.apache.commons:commons-text:1.9;; esac
  printf '//> using dep %s\n@main def run() = println(org.apache.commons.lang3.StringUtils.capitalize("x"))\n' "$dep" > "$dir/main.scala"
  for how in plain tree; do
    extra=(); [ "$how" = tree ] && extra=(-r "file://$dir/.socket/vendor/coursier")
    ( cd "$dir" && timeout 900 java -jar "$JAR" compile main.scala "${extra[@]}" --server=false --jvm system -p > out-$how.txt 2> err-$how.txt; echo $? > exit-$how.txt )
    echo "scala-cli single-file  $row  $how  exit=$(cat $dir/exit-$how.txt)  $(tr ':' '\n' < $dir/out-$how.txt | grep commons-lang3 | sed 's#.*/v1/##; s#.*/\(\.socket/.*\)#\1#' | tr '\n' ' ')"
  done
done
