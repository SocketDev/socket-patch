#!/bin/bash
# realgradle.sh <work-dir>: which lock entries real Gradle writes, and which a re-lock leaves. No socket-patch.
# Needs Docker (`dockerd`) for Gradle 5.6.4, 6.9.4 and 7.6.4 (images gradle:<v>-jdk11) and `gradle` on PATH (8.x).
# One `java` project, `lockAllConfigurations()`, com.socketfixture:victim from a file repository in the project.
#   1. Gradle 5.6.4 locks victim:1.9: the fourteen per-configuration files, `default.lockfile` among them.
#   2. The bump to 1.10.0 and a re-lock under 6.9.4, 7.6.4 and the host's Gradle: what stays of those files.
#   3. A configuration (`extra`, victim:1.9) locked and then removed from the build, re-locked: under the host's
#      Gradle (gradle.lockfile) and under 6.9.4 (a legacy file).
set -u
W=$(realpath -m "$1"); mkdir -p "$W"; cd "$W" || exit 1
show() { for f in "$1"/gradle.lockfile "$1"/gradle/dependency-locks/*.lockfile; do [ -f "$f" ] && printf '   %-52s %s\n' "${f#$1/}" "$(grep -v '^#' "$f" | tr '\n' ' ' | cut -c1-150)"; done; }
dk() { local img=$1 dir=$2; shift 2; timeout 280 docker run --rm --network none -v "$dir":/home/gradle/proj -w /home/gradle/proj "$img" gradle --no-daemon -q "$@"; }
host() { local dir=$1; shift; (cd "$dir" && GRADLE_USER_HOME="$W/gradle-home" timeout 280 gradle --no-daemon -q --offline "$@"); }
build() { printf "plugins { id 'java' }\nrepositories { maven { url = uri(\"\$rootDir/repo\") } }\ndependencyLocking { lockAllConfigurations() }\n%s\ndependencies { implementation 'com.socketfixture:victim:%s'\n%s }\n" "$3" "$2" "$4" > "$1/build.gradle"; }
mk() { rm -rf "$1"; mkdir -p "$1"; python3 - "$1" <<'PY'
import os, sys, zipfile
root = sys.argv[1]
for v in ('1.9', '1.10.0'):
    d = f'{root}/repo/com/socketfixture/victim/{v}'
    os.makedirs(d, exist_ok=True)
    open(f'{d}/victim-{v}.pom', 'w').write(f'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>com.socketfixture</groupId><artifactId>victim</artifactId><version>{v}</version></project>\n')
    with zipfile.ZipFile(f'{d}/victim-{v}.jar', 'w') as z:
        z.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
open(f'{root}/settings.gradle', 'w').write("rootProject.name = 'app'\n")
PY
}
mk "$W/g5"; build "$W/g5" 1.9 "" ""
dk gradle:5.6.4-jdk11 "$W/g5" dependencies --write-locks > "$W/g5.log" 2>&1; echo "== Gradle 5.6.4 locks victim:1.9: exit $?"; show "$W/g5"
for v in 6.9.4 7.6.4; do
  D=$W/up-$v; rm -rf "$D"; cp -a "$W/g5" "$D"; rm -rf "$D/.gradle" "$D/build"; build "$D" 1.10.0 "" ""
  dk gradle:$v-jdk11 "$D" dependencies --write-locks > "$D.log" 2>&1; echo "== Gradle $v: the bump and a re-lock over those files: exit $?"; show "$D"
done
D=$W/up-host; rm -rf "$D"; cp -a "$W/g5" "$D"; rm -rf "$D/.gradle" "$D/build"; build "$D" 1.10.0 "" ""
host "$D" dependencies --write-locks > "$D.log" 2>&1; echo "== $(gradle --version | grep '^Gradle'): the bump and a re-lock over those files: exit $?"; show "$D"
host "$D" dependencies --configuration default 2>&1 | grep -E '^default' | sed 's/^/   /'
D=$W/rm-host; mk "$D"; build "$D" 1.10.0 "configurations { extra }" " extra 'com.socketfixture:victim:1.9'"
host "$D" dependencies --write-locks > "$D.1.log" 2>&1; echo "== the host's Gradle, a configuration \`extra\` at victim:1.9: exit $?"; show "$D"
build "$D" 1.10.0 "" ""; host "$D" dependencies --write-locks > "$D.2.log" 2>&1; echo "== the configuration removed, re-locked: exit $?"; show "$D"
D=$W/rm-6.9.4; mk "$D"; build "$D" 1.10.0 "configurations { extra }" " extra 'com.socketfixture:victim:1.9'"
dk gradle:6.9.4-jdk11 "$D" dependencies --write-locks > "$D.1.log" 2>&1; echo "== Gradle 6.9.4, a configuration \`extra\` at victim:1.9: exit $?"; show "$D"
build "$D" 1.10.0 "" ""; dk gradle:6.9.4-jdk11 "$D" dependencies --write-locks > "$D.2.log" 2>&1; echo "== the configuration removed, re-locked: exit $?"; show "$D"
