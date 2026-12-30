#!/usr/bin/env bash
# The same-GAV (unsuffixed) grant's snippet for an artifact no cache holds yet:
# does Mill ask the Socket repository or its default one first?
# usage: samecold.sh <mill launcher> <work dir> <port>
set -u
MILL=$1; WORK=$2; PORT=$3
export COURSIER_REPOSITORIES="${COURSIER_REPOSITORIES:-https://maven-central.storage-download.googleapis.com/maven2}"
VER=$(basename "$MILL" | sed 's/^mill-//'); dir="$WORK/$VER/samecold-d"
[ -e "$dir" ] && { echo "row dir exists: $dir" >&2; exit 2; }
mkdir -p "$dir"; SAME="http://127.0.0.1:$PORT/same/maven2"; GA=org.apache.commons:commons-collections4
case "$VER" in
 0.*) cat > "$dir/build.sc" <<S
import mill._, scalalib._

object app extends JavaModule {
  def ivyDeps = Agg(ivy"$GA:4.4".forceVersion())
  def repositoriesTask = T.task { super.repositoriesTask() ++ Seq(coursier.maven.MavenRepository("$SAME")) }
}
S
  task=app.resolvedRunIvyDeps;;
 *) cat > "$dir/build.mill" <<S
package build
import mill.*, javalib.*

object app extends JavaModule {
  def mvnDeps = Seq(mvn"$GA:4.4")
  def repositories = Task { Seq("$SAME") ++ super.repositories() }
  def depManagement = Task { super.depManagement() ++ Seq(mvn"$GA:4.4") }
}
S
  task=app.resolvedRunMvnDeps;;
esac
( cd "$dir" && timeout 900 "$MILL" -i show $task > out.txt 2> err.txt; echo $? > exit.txt )
echo "mill $VER  samecold-d  exit=$(cat $dir/exit.txt)  $(grep -o '/v1/[^"]*commons-collections4[^"]*' $dir/out.txt | sed 's#/v1/##')"
