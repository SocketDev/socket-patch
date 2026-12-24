#!/bin/bash
# hostedrow.sh <name> <file under svc/.mvn | none>
# The hosted half: the bench's Maven fixture as module `svc` of a two-pom reactor, with a `.mvn`
# directory in the module. Hosted mode reports a module with a `.mvn` of its own
# (redirect_maven_trusted_checksums_unenforced: a Maven started there does not read the root's
# Trusted Checksums pin). Prints the scan's exit code, the warning codes and the .mvn files.
# ROWS_HOME holds sp-main and fx/maven.serve.log (see ../bench/README.md); ROWS is a scratch dir.
set -u; HERE=$(cd "$(dirname "$0")" && pwd)
S=${ROWS_HOME:?}; ROWS=${ROWS:?}; name=$1; file=$2
FX=$(sed -n 's/^# fixture: //p' "$S/fx/maven.serve.log" | head -1)
R=$ROWS/$name; mkdir -p "$R/repo/svc"
( cd "$FX" && tar cf - --exclude=.git . ) | ( cd "$R/repo/svc" && tar xf - )
cat > "$R/repo/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.socket.bench</groupId>
  <artifactId>bench-root</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>svc</module>
  </modules>
</project>
POM
if [ "$file" != none ]; then mkdir -p "$R/repo/svc/.mvn/$(dirname "$file")"; : > "$R/repo/svc/.mvn/$file"; fi
( cd "$R/repo" && git init -q . && git add -A . >/dev/null 2>&1 )
out=$("$HERE/../bench/sp.sh" maven "$R/repo" scan --json 2>"$R/scan.err"); rc=$?
echo "$out" > "$R/scan.json"
echo "svc/.mvn/$file"
echo "  scan --cwd repo:  exit $rc  $(python3 - "$R/scan.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
ev={}
for e in d.get("events",[]): ev[e.get("action","?")]=ev.get(e.get("action","?"),0)+1
print("events", ev, "| warnings:", ", ".join(sorted({w.get("code","?") for w in d.get("warnings",[])})) or "none")
for w in d.get("warnings",[]):
    if "unenforced" in w.get("code",""): print("    ", (w.get("detail") or w.get("message") or "")[:260])
PY
)"
echo "  .mvn files:       $(cd "$R/repo" && find . -path ./.git -prune -o -path '*/.mvn/*' -type f -print | sort | tr '\n' ' ')"
