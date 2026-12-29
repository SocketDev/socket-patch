#!/bin/bash
# gradledrop.sh <cli> <new-work-dir> <dir holding the upstream javax.inject/1 files>:
# a Gradle build that declares mavenLocal(); the ~/.m2 copy takes an agent patch (the Gradle
# cache is cold). Then mavenLocal() leaves build.gradle, and each command runs on a copy of
# that state: apply, the check, vex, rollback, remove (plain and --json).
set -u
SP=$(realpath "$1"); W=$(realpath -m "$2"); SRC=$(realpath "$3")
[ -e "$W" ] && { echo "refusing: $W exists"; exit 2; }
T=$(cd "$(dirname "$0")" && pwd)
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
B=$W/base; P=$B/app; mkdir -p "$P" "$B/home/.m2/repository/javax/inject/javax.inject"
cp -a "$SRC" "$B/home/.m2/repository/javax/inject/javax.inject/1"
printf "rootProject.name = 'app'\n" > "$P/settings.gradle"
printf "plugins { id 'java' }\nrepositories { mavenLocal(); mavenCentral() }\ndependencies { implementation 'javax.inject:javax.inject:1' }\n" > "$P/build.gradle"
git init -q "$P"
spin() { local R=$1; shift; (cd "$R/app" && env -i PATH="$PATH" HOME="$R/home" GRADLE_USER_HOME="$R/home/.gradle" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 GIT_CEILING_DIRECTORIES="$W" "$SP" "$@" 2>&1); }
JAR=home/.m2/repository/javax/inject/javax.inject/1/javax.inject-1.jar
python3 "$T/../mvnlayout/stagejar.py" "$P" pkg:maven/javax.inject/javax.inject@1 "$B/$JAR" > /dev/null
out=$(spin "$B" apply --offline); echo "apply, mavenLocal() declared: exit $?  the ~/.m2 jar: $(mark "$B/$JAR")  $(echo "$out" | grep -E 'Summary' | head -1)"
printf "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { implementation 'javax.inject:javax.inject:1' }\n" > "$P/build.gradle"
echo "mavenLocal() removed from build.gradle; then, each on a copy of that state:"
i=0
for cmd in "apply --offline" "apply --check --offline" "vex --offline --product pkg:generic/app@1 --output vex.json" "rollback --offline --yes" "remove pkg:maven/javax.inject/javax.inject@1 --offline --yes"; do
  i=$((i+1)); for form in plain json; do
    R=$W/c$i$form; cp -a "$B" "$R"
    if [ $form = plain ]; then out=$(spin "$R" $cmd); rc=$?; echo "--- $cmd: exit $rc"; echo "$out" | sed "s|$R/||g" | cut -c1-520 | sed 's/^/    /'
    else out=$(spin "$R" $cmd --json); rc=$?; echo "$out" | python3 -c "
import json,sys
raw=sys.stdin.read()
try: d=json.loads(raw)
except Exception as e: print('    --json: unparsable', e, raw[:300]); sys.exit()
print('    --json: exit $rc status', d.get('status'), 'events', [(e.get('action'), e.get('errorCode')) for e in d.get('events',[])], 'warnings', [w.get('code') for w in d.get('warnings',[])])"; fi
    echo "    after: the ~/.m2 jar: $(mark "$R/$JAR"); records: $(python3 -c "import json;print(len(json.load(open('$R/app/.socket/manifest.json'))['patches']))" 2>/dev/null || echo none); blobs: $(ls "$R/app/.socket/blobs" 2>/dev/null | wc -l)"
  done
done
