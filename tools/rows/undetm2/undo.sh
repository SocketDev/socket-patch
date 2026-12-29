#!/bin/bash
# undo.sh <name> <rollback|remove|list>: the jar patched while only the Maven 3.9 repository
# existed; then the Maven <3.9 directory appears; then the undo (or list).
set -u; . "$(dirname "$0")/../mvnlayout/common.sh"
name=$1; what=$2; newrow "$name"
printf -- '-Dmaven.repo.local=.m2/repo -B -ntp\n' > "$R/proj/.mvn/maven.config"
cp=$(mvncp)
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
sp apply --offline >/dev/null; echo "apply (one repository): exit $?  the jar: $(mark "$cp")"
mkdir -p "$R/proj/.m2/repo"
case $what in
  rollback) cmd="rollback --offline --yes" ;;
  remove)   cmd="remove pkg:maven/javax.inject/javax.inject@1 --offline --yes" ;;
  list)     cmd="list" ;;
esac
out=$(sp $cmd); rc=$?; echo "--- $cmd: exit $rc"; echo "$out" | cut -c1-700 | sed 's/^/    /'
echo "the jar: $(mark "$cp")   manifest records: $(python3 -c "import json;print(len(json.load(open('$R/proj/.socket/manifest.json'))['patches']))" 2>/dev/null || echo 'no manifest')"
out=$(sp $cmd --json); rc=$?
echo "$out" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception as e: print('    --json: unparsable', e); sys.exit()
ev=[(e.get('action'), e.get('reason') or e.get('errorCode')) for e in d.get('events',[])]
print('    --json (second run): exit $rc status', d.get('status'), 'events', ev, 'warnings', [w.get('code') for w in d.get('warnings',[])])"
echo "the jar: $(mark "$cp")   manifest records: $(python3 -c "import json;print(len(json.load(open('$R/proj/.socket/manifest.json'))['patches']))" 2>/dev/null || echo 'no manifest')"
cp2=$(mvncp -o); echo "build reads:   ${cp2#$R/}  -> $(mark "$cp2")"
