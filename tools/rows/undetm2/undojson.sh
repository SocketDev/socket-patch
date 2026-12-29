#!/bin/bash
# undojson.sh <name> <rollback|remove>: as undo.sh, the first run under --json; then the blobs
# left, and the recovery the warning names (MAVEN_REPO_LOCAL set to the repository the build uses).
set -u; . "$(dirname "$0")/../mvnlayout/common.sh"
name=$1; what=$2; newrow "$name"
printf -- '-Dmaven.repo.local=.m2/repo -B -ntp\n' > "$R/proj/.mvn/maven.config"
cp=$(mvncp)
python3 "$T/stagejar.py" "$R/proj" pkg:maven/javax.inject/javax.inject@1 "$cp" >/dev/null
echo "blobs staged: $(ls "$R/proj/.socket/blobs" | wc -l)"
sp apply --offline >/dev/null; echo "apply (one repository): exit $?  the jar: $(mark "$cp")"
mkdir -p "$R/proj/.m2/repo"
case $what in
  rollback) cmd="rollback --offline --yes" ;;
  remove)   cmd="remove pkg:maven/javax.inject/javax.inject@1 --offline --yes" ;;
esac
if [ "${CONTROL:-}" = env ]; then
  out=$( cd "$R/proj" && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" MAVEN_REPO_LOCAL="$R/proj/.m2/repo -B -ntp" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$ROWS" "$SP" $cmd --json 2>&1 ); rc=$?
  echo "(control: MAVEN_REPO_LOCAL names the repository the build uses)"
else
  out=$(sp $cmd --json); rc=$?
fi
echo "$out" | python3 -c "
import json,sys
raw=sys.stdin.read()
try: d=json.loads(raw)
except Exception as e: print('    --json: unparsable', e, raw[:600]); sys.exit()
ev=[(e.get('action'), e.get('errorCode'), (e.get('reason') or '')[:160]) for e in d.get('events',[])]
print('--- $cmd --json: exit $rc status', d.get('status')); print('    events', ev); print('    warnings', [(w.get('code'), w.get('detail','')[:200]) for w in d.get('warnings',[])])"
echo "the jar: $(mark "$cp")   manifest records: $(python3 -c "import json;print(len(json.load(open('$R/proj/.socket/manifest.json'))['patches']))" 2>/dev/null || echo 'no manifest')   blobs left: $(ls "$R/proj/.socket/blobs" 2>/dev/null | wc -l)"
