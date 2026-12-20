#!/bin/bash
# jvmrow.sh <name> <jvm.config|maven.config> [repo|home]: the project names its local repository
# (-Dmaven.repo.local, the default) or its user.home (`home`) in .mvn/<file>; ~/.m2/repository
# holds a copy from an earlier build. #2312's states 4 and 5; maven.config is the control.
set -u; . "$(dirname "$0")/common.sh"
newrow "$1"; file=$2; what=${3:-repo}; warm; mkdir -p "$R/home/.m2"; cp -a "$ROWS/warm" "$R/home/.m2/repository"
if [ "$what" = home ]; then mkdir -p "$R/home2"; printf -- '-Duser.home=%s\n' "$R/home2" > "$R/proj/.mvn/$file"; MO=""
else printf -- '-Dmaven.repo.local=%s\n' "$R/repo" > "$R/proj/.mvn/$file"; fi
cp=$(mvncp); echo "build reads:   ${cp#$R/}"
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
report
