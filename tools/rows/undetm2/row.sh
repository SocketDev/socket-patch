#!/bin/bash
# row.sh <name>: a Maven project whose .mvn/maven.config holds one line,
# "-Dmaven.repo.local=.m2/repo -B -ntp". Maven 3.9+ reads the line as one argument (the
# repository is "<proj>/.m2/repo -B -ntp"); Maven before 3.9 splits it (the repository is
# "<proj>/.m2/repo"). With both directories present and no Maven Wrapper the CLI scans
# neither (maven_local_repository_undetermined). The row prints what apply, apply --check
# and vex say (plain and --json) in each state, and which jar real Maven reads.
set -u; . "$(dirname "$0")/../mvnlayout/common.sh"
name=$1; newrow "$name"
printf -- '-Dmaven.repo.local=.m2/repo -B -ntp\n' > "$R/proj/.mvn/maven.config"
cp=$(mvncp); echo "build reads:   ${cp#$R/}"
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
three() {
  local out rc
  for cmd in "apply --offline" "apply --check --offline" "vex --offline --output $R/vex.json"; do
    rm -f "$R/vex.json"
    out=$(sp $cmd); rc=$?
    echo "--- $cmd: exit $rc"; echo "$out" | cut -c1-600 | sed 's/^/    /'
    [ -f "$R/vex.json" ] && python3 -c "import json; d=json.load(open('$R/vex.json')); print('    statements:', [s.get('status') for s in d.get('statements',[])])"
    out=$(sp $cmd --json); rc=$?
    echo "$out" | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
except Exception as e:
    print('    --json: unparsable', e); sys.exit()
ev=[(e.get('action'), e.get('reason') or e.get('errorCode')) for e in d.get('events',[])]
print('    --json: exit $rc status', d.get('status'), 'events', ev, 'warnings', [w.get('code') for w in d.get('warnings',[])], 'summary', d.get('summary'))"
  done
  local cp2; cp2=$(mvncp -o); echo "build reads:   ${cp2#$R/}  -> $(mark "$cp2")"
}
echo "===== state 1: only the Maven 3.9 repository exists; the record staged, nothing applied"
case ${ORDER:-apply-first} in
  apply-first)
    three
    echo "===== state 2: the Maven <3.9 directory appears (mkdir .m2/repo), the jar already patched"
    mkdir -p "$R/proj/.m2/repo"; three ;;
  both-first)
    echo "===== state 2': both directories exist before any apply (the jar unpatched)"
    mkdir -p "$R/proj/.m2/repo"; three ;;
esac
