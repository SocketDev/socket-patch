# Sourced by the row scripts. T: this directory. ROWS: a scratch directory for the rows.
T=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROWS=${ROWS:?set ROWS to a scratch directory}
SP=${SP:?set SP to the socket-patch binary}
mkdir -p "$ROWS"
newrow() { R=$ROWS/$1; rm -rf "$R"; mkdir -p "$R/home" "$R/proj/.mvn"; cp "$T/pom.xml" "$R/proj/"; ( cd "$R/proj" && git init -q . ); MO="-Duser.home=$R/home"; MA=""; }
# The jar real Maven puts on the classpath (user.home moved: the JVM ignores $HOME).
mvncp() { ( cd "$R/proj" && HOME=$R/home MAVEN_OPTS="$MO" MAVEN_ARGS="$MA" mvn -q -B "$@" dependency:build-classpath -Dmdep.outputFile=/dev/stdout 2>&1 | grep -v 'Picked up' | tail -1 ); }
sp() { ( cd "$R/proj" && env -i PATH="$PATH" HOME="$R/home" MAVEN_OPTS="$MO" MAVEN_ARGS="$MA" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 GIT_CEILING_DIRECTORIES="$ROWS" "$SP" "$@" 2>&1 ); }
mark() { [ "$(unzip -l "$1" 2>/dev/null | grep -c SOCKET_PATCHED)" = 1 ] && echo PATCHED || echo upstream; }
# A flat repository with the upstream jar and the plugins, for the rows that need an earlier copy.
warm() { [ -d "$ROWS/warm" ] || ( cd "$T" && mkdir -p "$ROWS/warmproj" && cp pom.xml "$ROWS/warmproj/" && cd "$ROWS/warmproj" && mvn -q -B -Dmaven.repo.local="$ROWS/warm" dependency:build-classpath -Dmdep.outputFile=/dev/null >/dev/null 2>&1 ); }
report() {   # after the stage: apply, apply --check, vex, the build again, every copy
  local out rc st cp2
  out=$(sp apply --offline); rc=$?; echo "apply:         exit $rc  $(echo "$out" | grep -E 'Summary|rror|Warning' | head -3 | tr '\n' ' ')"
  out=$(sp apply --check --offline); rc=$?; echo "apply --check: exit $rc  $(echo "$out" | tail -2 | tr '\n' ' ')"
  out=$(sp vex --offline --output "$R/vex.json"); rc=$?
  st=$(python3 -c "import json; d=json.load(open('$R/vex.json')); print(','.join(s.get('status','?') for s in d.get('statements',[])) or 'no statement')" 2>/dev/null || echo "no document")
  echo "vex:           exit $rc  $st  $(echo "$out" | grep -v '^Wrote' | head -2 | tr '\n' ' ' | cut -c1-200)"
  cp2=$(mvncp -o); echo "build reads:   ${cp2#$R/}  -> $(mark "$cp2")"
  for j in $(find "$R" -name 'javax.inject-1.jar' -not -path '*/proj/*' | sort); do echo "  copy ${j#$R/}: $(mark "$j")"; done
}
