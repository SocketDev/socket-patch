#!/bin/bash
# endrow.sh <row directory made by pomrow.sh> <version the scan asked about>: the row followed to its end.
# Stages the agent record a scan would write for that version (mvnlayout/stagejar.py), then apply,
# apply --check, vex and the jar real Maven reads.
set -u
SP=${SP:?}; R=$1; ver=$2; T=$(cd "$(dirname "$0")/.." && pwd)
MO="-Duser.home=$R/home"
sp() { ( cd "$R/proj" && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$(dirname "$R")" "$SP" "$@" 2>&1 ); }
jar=$R/home/.m2/repository/commons-io/commons-io/$ver/commons-io-$ver.jar
python3 "$T/mvnlayout/stagejar.py" "$R/proj" "pkg:maven/commons-io/commons-io@$ver" "$jar" >/dev/null
out=$(sp apply --offline); echo "apply: exit $?  $(echo "$out" | grep -E 'pkg:|Summary' | tr '\n' ' ')"
out=$(sp apply --check --offline); echo "apply --check: exit $?  $(echo "$out" | tail -1)"
out=$(sp vex --offline --output "$R/vex.json"); echo "vex: exit $?"
python3 -c "
import json; d=json.load(open('$R/vex.json'))
for s in d.get('statements',[]):
    print('  statement:', s.get('status'), [(p.get('@id'), [c.get('@id') for c in p.get('subcomponents',[])]) for p in s.get('products',[])])"
cp=$(cd "$R/proj" && HOME=$R/home MAVEN_OPTS="$MO" mvn -q -B -o dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>&1 | grep -v 'Picked up' | tail -1)
echo "mvn reads: ${cp#$R/home/.m2/repository/}  patched: $([ "$(unzip -l "$cp" | grep -c SOCKET_PATCHED)" = 1 ] && echo yes || echo no)"
