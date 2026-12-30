#!/usr/bin/env bash
# The manual same-GAV recipe of docs/design/sbt-support.md ("Mill (vendored mode
# deferred)"): two lines in .mill-jvm-opts over a tree the user keeps.
# usage: jvmopts.sh <mill launcher> <work dir> <patched jar>
# `central` in the recipe is spelled as its mirror here (Central answers 429).
set -u
MILL=$1; WORK=$2; JAR=$3
MIRROR=https://maven-central.storage-download.googleapis.com/maven2
export COURSIER_REPOSITORIES="$MIRROR"
VER=$(basename "$MILL" | sed 's/^mill-//'); dir="$WORK/$VER/jvmopts-t"
[ -e "$dir" ] && { echo "row dir exists: $dir" >&2; exit 2; }
T="$dir/.socket/vendor/maven/org/apache/commons/commons-lang3/3.11"; mkdir -p "$T"
cp "$JAR" "$T/commons-lang3-3.11.jar"
cat > "$T/commons-lang3-3.11.pom" <<S
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <version>3.11</version>
  <packaging>jar</packaging>
</project>
S
echo "-Dsocket.patch.vendor.guard=true" > "$dir/.socket/vendor/mill.vmoptions"
printf -- '-Dcoursier.repositories=file://${PWD}/.socket/vendor/maven|ivy2Local|%s\n-XX:VMOptionsFile=${PWD}/.socket/vendor/mill.vmoptions\n' "$MIRROR" > "$dir/.mill-jvm-opts"
case "$VER" in
 0.*) printf 'import mill._, scalalib._\n\nobject app extends JavaModule {\n  def ivyDeps = Agg(ivy"org.apache.commons:commons-text:1.9")\n}\n' > "$dir/build.sc"; task=app.resolvedRunIvyDeps;;
 *) printf 'package build\nimport mill.*, javalib.*\n\nobject app extends JavaModule {\n  def mvnDeps = Seq(mvn"org.apache.commons:commons-text:1.9")\n}\n' > "$dir/build.mill"; task=app.resolvedRunMvnDeps;;
esac
( cd "$dir" && timeout 900 "$MILL" -i show $task > out.txt 2> err.txt; echo $? > exit.txt )
echo "mill $VER  jvmopts-t  exit=$(cat $dir/exit.txt)  $(grep -o '"[^"]*commons-lang3[^"]*"' $dir/out.txt | sed 's#.*/v1/##; s#.*/\(\.socket/.*\)#\1#' | tr -d '"')"
# the tree gone: the recipe says the build fails closed
mv "$dir/.socket" "$dir/socket-moved-away"
( cd "$dir" && timeout 900 "$MILL" -i show $task > out2.txt 2> err2.txt; echo $? > exit2.txt )
echo "mill $VER  jvmopts-t, tree moved away  exit=$(cat $dir/exit2.txt)  $(grep -o '"[^"]*commons-lang3[^"]*"' $dir/out2.txt | sed 's#.*/v1/##' | tr -d '"')  $(grep -m1 -i 'error\|could not\|No such' $dir/err2.txt $dir/out2.txt | cut -c1-160)"
