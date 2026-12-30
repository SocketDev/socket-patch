#!/usr/bin/env bash
# Paste the Mill snippet `redirect_mill_manual_snippet` prints into real Mill
# builds and ask Mill which commons-lang3 the module resolves.
# usage: rows.sh <mill launcher> <work dir> <port> <rows...>
#   rows: base-t snip-t base-d snip-d same-t literal-t
# The stand-in repository (serve.py) must be up on <port>.
# Maven Central answered 429 to one request in three here, so the tools' own
# default repository is its Google-hosted mirror (COURSIER_REPOSITORIES).
export COURSIER_REPOSITORIES="${COURSIER_REPOSITORIES:-https://maven-central.storage-download.googleapis.com/maven2}"
set -u
MILL=$1; WORK=$2; PORT=$3; shift 3
VER=$(basename "$MILL" | sed 's/^mill-//')
SUF="http://127.0.0.1:$PORT/suffixed/maven2"
SAME="http://127.0.0.1:$PORT/same/maven2"
G=org.apache.commons; A=commons-lang3; PV=3.11-socket.abcdef12

old() { case "$VER" in 0.*) return 0;; *) return 1;; esac; }

# The two lines the warning prints, verbatim, for a repository and a version.
snippet_1x() { cat <<S
  def repositories = Task { Seq("$1") ++ super.repositories() }
  def depManagement = Task { super.depManagement() ++ Seq(mvn"$G:$A:$2") }
S
}
snippet_0x_repo() { cat <<S
  def repositoriesTask = T.task { super.repositoriesTask() ++ Seq(coursier.maven.MavenRepository("$1")) }
S
}
snippet_0x_dep() { cat <<S
  def ivyDeps = super.ivyDeps() ++ Agg(ivy"$G:$A:$1".forceVersion())
S
}

write() { # <dir> <own deps line> <pasted lines>
  mkdir -p "$1"
  if old; then
    printf 'import mill._, scalalib._\n\nobject app extends JavaModule {\n%s\n%s\n}\n' "$2" "$3" > "$1/build.sc"
  else
    printf '%spackage build\nimport mill.*, javalib.*\n\nobject app extends JavaModule {\n%s\n%s\n}\n' "${HEADER:-}" "$2" "$3" > "$1/build.mill"
  fi
}

for row in "$@"; do
  dir="$WORK/$VER/$row"
  if [ -e "$dir" ]; then echo "row dir exists: $dir" >&2; exit 2; fi
  case "$row" in *-t) dep="$G:commons-text:1.9";; *-d) dep="$G:$A:3.11";; esac
  if old; then own="  def ivyDeps = Agg(ivy\"$dep\")"; else own="  def mvnDeps = Seq(mvn\"$dep\")"; fi
  case "$row" in
    base-*) paste="";;
    snip-*)
      if old; then
        # merged by hand: the pasted `def ivyDeps` cannot sit beside the module's own
        own="  def ivyDeps = Agg(ivy\"$dep\") ++ Agg(ivy\"$G:$A:$PV\".forceVersion())"
        paste="$(snippet_0x_repo "$SUF")"
      else
        paste="$(snippet_1x "$SUF" "$PV")"
      fi;;
    literal-*)
      if old; then paste="$(snippet_0x_repo "$SUF")
$(snippet_0x_dep "$PV")"; else paste="$(snippet_1x "$SUF" "$PV")"; fi;;
    both-d) # the direct dependency and the patched one side by side, no force
      if old; then own="  def ivyDeps = Agg(ivy\"$dep\", ivy\"$G:$A:$PV\")"; paste="$(snippet_0x_repo "$SUF")"
      else own="  def mvnDeps = Seq(mvn\"$dep\", mvn\"$G:$A:$PV\")"; paste="  def repositories = Task { Seq(\"$SUF\") ++ super.repositories() }"; fi;;
    force-d|force-t) # 1.x: the 0.x spelling, a forced dependency beside the module's own
      own="  def mvnDeps = Seq(mvn\"$dep\", mvn\"$G:$A:$PV\".forceVersion())"; paste="  def repositories = Task { Seq(\"$SUF\") ++ super.repositories() }";;
    edit-d) # the direct dependency's own version edited
      if old; then own="  def ivyDeps = Agg(ivy\"$G:$A:$PV\")"; paste="$(snippet_0x_repo "$SUF")"
      else own="  def mvnDeps = Seq(mvn\"$G:$A:$PV\")"; paste="  def repositories = Task { Seq(\"$SUF\") ++ super.repositories() }"; fi;;
    dm-*) # 0.12: the 1.x remedy in 0.12's spelling
      paste="$(snippet_0x_repo "$SUF")
  def depManagement = T { super.depManagement() ++ Agg(ivy\"$G:$A:$PV\") }";;
    same-*)
      if old; then
        own="  def ivyDeps = Agg(ivy\"$dep\") ++ Agg(ivy\"$G:$A:3.11\".forceVersion())"
        paste="$(snippet_0x_repo "$SAME")"
      else
        paste="$(snippet_1x "$SAME" "3.11")"
      fi;;
  esac
  write "$dir" "$own" "$paste"
  if old; then task=app.resolvedRunIvyDeps; else task=app.resolvedRunMvnDeps; fi
  ( cd "$dir" && timeout 900 "$MILL" -i show $task > out.txt 2> err.txt; echo $? > exit.txt )
  ex=$(cat "$dir/exit.txt")
  got=$(grep -o '[^"/]*/[^"/]*/commons-lang3[^"]*\.jar' "$dir/out.txt" | sed 's#.*/\(commons-lang3[^/]*\.jar\)#\1#' | sort -u | tr '\n' ' ')
  from=$(grep -o '"[^"]*commons-lang3[^"]*\.jar"' "$dir/out.txt" | sed -n 's#.*/v1/\(https\?/[^/]*\)/\(suffixed\|same\|maven2\).*#\1/\2#p' | sort -u | tr '\n' ' ')
  echo "mill $VER  $row  exit=$ex  lang3: ${got:-none}  from: ${from:-n/a}"
  if [ "$ex" != 0 ]; then grep -m3 -i "error\|defined twice\|already defined\|not found\|double definition" "$dir/err.txt" "$dir/out.txt" | cut -c1-240; fi
done
