#!/bin/bash
# repolocal.sh <name> <props|config|props-alone>: where a Maven 4 build keeps its jars when
# `maven.repo.local` is set in <root>/.mvn/maven-user.properties, and where agent mode looks.
#   props:        the property in .mvn/maven-user.properties; an earlier copy of the jar in ~/.m2/repository
#   config:       the control: the same value as a -D line of .mvn/maven.config; the earlier copy too
#   props-alone:  as props, no earlier copy
# Put Maven 4's bin first on PATH (`mvn` is what ../mvnlayout/common.sh runs). ROWS, SP as there.
set -u; . "$(dirname "$0")/../mvnlayout/common.sh"
name=$1; how=${2:-props}; newrow "$name"
mvn -v 2>/dev/null | grep -m1 'Apache Maven'
case $how in
  props|props-alone) printf 'maven.repo.local=${session.rootDirectory}/.m2repo\n' > "$R/proj/.mvn/maven-user.properties" ;;
  config) printf -- '-Dmaven.repo.local=${session.rootDirectory}/.m2repo\n' > "$R/proj/.mvn/maven.config" ;;
esac
( cd "$R/proj" && for f in .mvn/maven-user.properties .mvn/maven.config; do [ -f $f ] && echo "$f: $(cat $f)"; done )
cp=$(mvncp); echo "build reads:   ${cp#$R/}"
if [ "$how" != props-alone ]; then
  warm; mkdir -p "$R/home/.m2"; cp -r "$ROWS/warm" "$R/home/.m2/repository"
  find "$R/home/.m2/repository" -name _remote.repositories -delete
  echo "earlier copy:  home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar ($(cmp -s "$cp" "$R/home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar" && echo the same bytes || echo other bytes))"
fi
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
report
out=$(sp rollback --offline); echo "rollback:      exit $?  $(echo "$out" | grep -E 'Summary|rror|Warning|olled' | head -2 | tr '\n' ' ' | cut -c1-200)"
for j in $(find "$R" -name 'javax.inject-1.jar' -not -path '*/proj/target/*' | sort); do echo "  copy ${j#$R/}: $(mark "$j")"; done
