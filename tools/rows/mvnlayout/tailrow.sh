#!/bin/bash
# tailrow.sh <name>: the jar is only in a repository the project chains behind its own
# (-Dmaven.repo.local.tail in .mvn/maven.config, Maven 3.9.2 and later).
set -u; . "$(dirname "$0")/common.sh"
newrow "$1"; warm; cp -a "$ROWS/warm" "$R/tail"
printf -- '-Dmaven.repo.local.tail=%s\n' "$R/tail" > "$R/proj/.mvn/maven.config"
cp=$(mvncp -o); echo "build reads:   ${cp#$R/}"
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
report
