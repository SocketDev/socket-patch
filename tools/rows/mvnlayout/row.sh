#!/bin/bash
# row.sh <name> <earlier copy at the root: yes|no> <where: config|opts|args|jvm|none> [more -D properties]
# The split local repository (-Daether.enhancedLocalRepository.split=true) set in .mvn/maven.config,
# MAVEN_OPTS, MAVEN_ARGS or .mvn/jvm.config; `none` is the control. `yes` resolves the project once
# before the setting, as a machine that built it earlier has.
set -u; . "$(dirname "$0")/common.sh"
name=$1; flat=$2; where=$3; shift 3; newrow "$name"
[ "$flat" = yes ] && mvncp >/dev/null
props="-Daether.enhancedLocalRepository.split=true"; for p in "$@"; do props="$props $p"; done
case $where in
  config) printf '%s\n' $props > "$R/proj/.mvn/maven.config" ;;
  jvm)    printf '%s\n' $props > "$R/proj/.mvn/jvm.config" ;;
  opts)   MO="$MO $props" ;;
  args)   MA="$props" ;;
esac
cp=$(mvncp); echo "build reads:   ${cp#$R/}"
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
report
