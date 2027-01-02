#!/bin/bash
# harm.sh [variant...]     (control ns41 mv41 mv41-bare)
# A build where Maven 3 and Maven 4 select different versions of the patched artifact, under a
# hosted scan. The project depends on dev.socket.row:managing:1.0, whose pom manages
# io.midadi2:bech2-client to 3.3.8 and depends on dev.socket.row:mid:1.0, which depends on
# bech2-client 3.3.7 (the patch's base). Maven 3 ignores a dependency's own management; Maven 4
# applies it to what that dependency brings in.
# ROWS_HOME holds sp-main and fx/maven.serve.log; ROWS is a scratch dir; MVN3 and MVN4 are the two
# launchers. Prints what each Maven resolves before the scan, what the scan does, and what the
# project's Maven resolves after it.
# The bench's stand-in serves no maven2 artifact, so for the "after" line a copy of the 3.3.7 jar
# and pom stands in for 3.3.7-socket.07ea3d34 in the probe's local repository and the probe turns
# the Trusted Checksums check off on its command line. Nothing else of the scan's output changes.
set -u; HERE=$(cd "$(dirname "$0")" && pwd)
S=${ROWS_HOME:?}; ROWS=${ROWS:?}; MVN3=${MVN3:-mvn}; MVN4=${MVN4:?}
FX=$(sed -n 's/^# fixture: //p' "$S/fx/maven.serve.log" | head -1)
M2=$(dirname "$FX")/home/.m2/repository
G=io/midadi2/bech2-client
art() { # art <dir> <artifact> <version> <pom body>
  mkdir -p "$1"; printf '<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>dev.socket.row</groupId>\n  <artifactId>%s</artifactId>\n  <version>%s</version>\n%s\n</project>\n' "$2" "$3" "$4" > "$1/$2-$3.pom"
  cp "$M2/$G/3.3.7/bech2-client-3.3.7.jar" "$1/$2-$3.jar"
}
DEP='<dependency><groupId>%s</groupId><artifactId>%s</artifactId><version>%s</version></dependency>'
art "$M2/dev/socket/row/mid/1.0" mid 1.0 "  <dependencies>$(printf "$DEP" io.midadi2 bech2-client 3.3.7)</dependencies>"
art "$M2/dev/socket/row/managing/1.0" managing 1.0 "  <dependencyManagement><dependencies>$(printf "$DEP" io.midadi2 bech2-client 3.3.8)</dependencies></dependencyManagement>
  <dependencies>$(printf "$DEP" dev.socket.row mid 1.0)</dependencies>"
mkdir -p "$M2/$G/3.3.8"
sed 's#<version>3.3.7</version>#<version>3.3.8</version>#' "$M2/$G/3.3.7/bech2-client-3.3.7.pom" > "$M2/$G/3.3.8/bech2-client-3.3.8.pom"
cp "$M2/$G/3.3.7/bech2-client-3.3.7.jar" "$M2/$G/3.3.8/bech2-client-3.3.8.jar"
# The probe's own local repository: the fixture's, plus the plugins Maven downloads.
REAL=$ROWS/m2real; mkdir -p "$ROWS"
if [ ! -f "$REAL/$G/3.3.7/bech2-client-3.3.7.pom" ]; then cp -r "$M2" "$REAL"; fi
# Maven 4 does not take the fixture's `central` markers for its own Central: without them every
# artifact of the probe's repository reads as installed locally, on both Mavens.
find "$REAL/io" "$REAL/org" "$REAL/com" -name _remote.repositories -delete 2>/dev/null
cp -r "$M2/dev" "$REAL/" ; cp -r "$M2/$G/3.3.8" "$REAL/$G/"
SUF=3.3.7-socket.07ea3d34; mkdir -p "$REAL/$G/$SUF"
sed "s#<version>3.3.7</version>#<version>$SUF</version>#" "$M2/$G/3.3.7/bech2-client-3.3.7.pom" > "$REAL/$G/$SUF/bech2-client-$SUF.pom"
cp "$M2/$G/3.3.7/bech2-client-3.3.7.jar" "$REAL/$G/$SUF/bech2-client-$SUF.jar"
resolves() { # resolves <mvn> <project> [extra args]: the versions of bech2-client on the classpath
  local mvn=$1 proj=$2; shift 2
  local out; out=$( cd "$proj" && "$mvn" -B -ntp -Dmaven.repo.local="$REAL" "$@" dependency:list -DincludeArtifactIds=bech2-client 2>&1 )
  local got; got=$(printf '%s\n' "$out" | grep -E '^\[INFO\] +io\.midadi2:bech2-client:jar:' | grep -o 'bech2-client:jar:[^: ]*' | sort -u | sed 's/.*:jar://' | tr '\n' ' ')
  if printf '%s\n' "$out" | grep -q 'BUILD SUCCESS' && [ -n "$got" ]; then echo "bech2-client $got"; else echo "no build: $(printf '%s\n' "$out" | grep -E 'ERROR|FATAL' | grep -v 'Picked up' | head -2 | cut -c1-230 | tr '\n' ' ')"; fi
}
[ $# -eq 0 ] && set -- control ns41 mv41 mv41-bare
for name in "$@"; do
  R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R"; cp -r "$FX" "$R/repo"
  ( cd "$R/repo" && rm -rf .git && python3 - "$name" <<'PY'
import re, sys
name = sys.argv[1]
pom = open("pom.xml").read()
NS40, NS41 = "http://maven.apache.org/POM/4.0.0", "http://maven.apache.org/POM/4.1.0"
head_end = pom.index(">", pom.index("<project")) + 1
head, rest = pom[:head_end], pom[head_end:]
mv = lambda text, v: text.replace("<modelVersion>4.0.0</modelVersion>", f"<modelVersion>{v}</modelVersion>", 1)
if name == "ns41":
    head = head.replace(NS40, NS41).replace("maven-4.0.0.xsd", "maven-4.1.0.xsd"); rest = mv(rest, "4.1.0")
elif name == "mv41":
    rest = mv(rest, "4.1.0")
elif name == "ns41-nomv":     # the 4.1.0 namespace and no <modelVersion>
    head = head.replace(NS40, NS41).replace("maven-4.0.0.xsd", "maven-4.1.0.xsd")
    rest = re.sub(r"\s*<modelVersion>4.0.0</modelVersion>", "", rest, count=1)
elif name == "mv41-bare":
    head = re.sub(r"<project[^>]*>", "<project>", head); rest = mv(rest, "4.1.0")
block = re.search(r"\s*<dependency>\s*<groupId>io\.midadi2</groupId>.*?</dependency>", rest, re.S).group(0)
rest = rest.replace(block, "\n    <dependency>\n      <groupId>dev.socket.row</groupId>\n      <artifactId>managing</artifactId>\n      <version>1.0</version>\n    </dependency>", 1)
open("pom.xml", "w").write(head + rest)
PY
    git init -q . && git add -A . >/dev/null 2>&1 && git -c user.name=r -c user.email=r@example.invalid commit -q -m base >/dev/null )
  echo "== $name: $(grep -o '<project[^>]*>' "$R/repo/pom.xml" | head -1 | grep -o 'xmlns="[^"]*"' || echo 'no xmlns') $(grep -o '<modelVersion>[^<]*</modelVersion>' "$R/repo/pom.xml" | head -1)"
  echo "  before, Maven 3:  $(resolves "$MVN3" "$R/repo")"
  echo "  before, Maven 4:  $(resolves "$MVN4" "$R/repo")"
  out=$("$HERE/../bench/sp.sh" maven "$R/repo" scan --json 2>"$R/scan.err"); rc=$?
  echo "$out" > "$R/scan.json"
  echo "  scan:             exit $rc  $(python3 - "$R/scan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ev = {}
for e in d.get("events", []):
    k = e.get("action", "?") + ("/" + e["errorCode"] if e.get("errorCode") else "")
    ev[k] = ev.get(k, 0) + 1
print("events", ev, "| warnings:", ", ".join(sorted({w.get("code", "?") for w in d.get("warnings", [])})) or "none")
for w in d.get("warnings", []):
    text = w.get("detail") or ""
    if "Maven 4" in text or "dependencyManagement" in text or "selects" in text:
        print("                    says:", text[:230])
PY
)"
  echo "  pom.xml:          $(cd "$R/repo" && if git diff --quiet -- pom.xml; then echo unchanged; else echo "pins $(grep -o '<version>3.3.7-socket[^<]*</version>' pom.xml | head -1)"; fi)"
  OFF=-Daether.artifactResolver.postProcessor.trustedChecksums=false
  echo "  after, Maven 3:   $(resolves "$MVN3" "$R/repo" $OFF)"
  echo "  after, Maven 4:   $(resolves "$MVN4" "$R/repo" $OFF)"
done
