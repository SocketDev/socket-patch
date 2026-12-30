#!/usr/bin/env bash
# Paste the scala-cli snippet `redirect_scala_cli_manual_snippet` prints into
# a real scala-cli directory build and ask scala-cli for the class path.
# usage: rows.sh <scala-cli.jar> <work dir> <port> <rows...>
#   rows: base-t noexcl-t snip-t base-d snip-d edit-d
# The stand-in repository (../millrows/serve.py) must be up on <port>.
set -u
JAR=$1; WORK=$2; PORT=$3; shift 3
export COURSIER_REPOSITORIES="${COURSIER_REPOSITORIES:-https://maven-central.storage-download.googleapis.com/maven2}"
SUF="http://127.0.0.1:$PORT/suffixed/maven2"
G=org.apache.commons; A=commons-lang3; PV=3.11-socket.abcdef12
for row in "$@"; do
  dir="$WORK/$row"
  if [ -e "$dir" ]; then echo "row dir exists: $dir" >&2; exit 2; fi
  mkdir -p "$dir"
  printf '@main def run() = println(org.apache.commons.lang3.StringUtils.capitalize("x"))\n' > "$dir/Main.scala"
  {
    case "$row" in
      base-t)   echo "//> using dep $G:commons-text:1.9";;
      noexcl-t) echo "//> using dep $G:commons-text:1.9"; echo "//> using repository $SUF"; echo "//> using dep $G:$A:$PV";;
      snip-t)   echo "//> using dep $G:commons-text:1.9,exclude=$G%$A"; echo "//> using repository $SUF"; echo "//> using dep $G:$A:$PV";;
      base-d)   echo "//> using dep $G:$A:3.11";;
      snip-d)   echo "//> using dep $G:$A:3.11"; echo "//> using repository $SUF"; echo "//> using dep $G:$A:$PV";;
      edit-d)   echo "//> using repository $SUF"; echo "//> using dep $G:$A:$PV";;
    esac
  } > "$dir/project.scala"
  ( cd "$dir" && timeout 900 java -jar "$JAR" compile . --server=false --jvm system -p > out.txt 2> err.txt; echo $? > exit.txt )
  ex=$(cat "$dir/exit.txt")
  got=$(tr ':' '\n' < "$dir/out.txt" | grep 'commons-lang3' | sed 's#.*/##' | sort -u | tr '\n' ' ')
  from=$(tr ':' '\n' < "$dir/out.txt" | grep 'commons-lang3' | sed -n 's#.*/v1/\(https\?/[^/]*\)/\(suffixed\|same\|maven2\).*#\1/\2#p' | sort -u | tr '\n' ' ')
  echo "scala-cli  $row  exit=$ex  lang3: ${got:-none}  from: ${from:-n/a}"
  if [ "$ex" != 0 ]; then grep -m4 -i "error\|not found\|429\|proxy" "$dir/err.txt" | cut -c1-240; fi
done
