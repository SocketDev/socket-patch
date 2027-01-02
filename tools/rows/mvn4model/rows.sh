#!/bin/bash
# rows.sh [variant...]
# The bench's Maven fixture with its root pom's header changed, under a hosted scan.
# ROWS_HOME holds sp-main and fx/maven.serve.log (see ../bench/README.md); ROWS is a scratch dir.
# SHAPE=transitive: the patched artifact is no longer declared by the project; a wrapper artifact
# (dev.socket.row:wrapper:1.0, written into the fixture's local repository) brings it in, so the
# only way to patch it is a <dependencyManagement> pin, which hosted mode writes only when the
# selection model says Maven selects the base version.
# Prints, per variant: what the pom declares, the scan's exit code, its events by action, its
# warning codes, the Maven 4 sentence when the scan says it, and whether pom.xml changed.
set -u; HERE=$(cd "$(dirname "$0")" && pwd)
S=${ROWS_HOME:?}; ROWS=${ROWS:?}
FX=$(sed -n 's/^# fixture: //p' "$S/fx/maven.serve.log" | head -1)
if [ "${SHAPE:-}" = transitive ]; then
  M2=$(dirname "$FX")/home/.m2/repository; W=$M2/dev/socket/row/wrapper/1.0; mkdir -p "$W"
  cat > "$W/wrapper-1.0.pom" <<'POM'
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.socket.row</groupId>
  <artifactId>wrapper</artifactId>
  <version>1.0</version>
  <dependencies>
    <dependency>
      <groupId>io.midadi2</groupId>
      <artifactId>bech2-client</artifactId>
      <version>3.3.7</version>
    </dependency>
  </dependencies>
</project>
POM
  [ -f "$W/wrapper-1.0.jar" ] || ( cd "$W" && mkdir -p j/META-INF && printf 'Manifest-Version: 1.0\n' > j/META-INF/MANIFEST.MF && (cd j && zip -q -r ../wrapper-1.0.jar .) && rm -rf j )
fi
[ $# -eq 0 ] && set -- control ns41 mv41 mv41-bare ns41-mv40 schema41 comment41
for name in "$@"; do
  R=$ROWS/$name; mkdir -p "$R"; cp -r "$FX" "$R/repo"
  ( cd "$R/repo" && rm -rf .git && python3 - "$name" <<'PY'
import os, re, sys
name = sys.argv[1]
pom = open("pom.xml").read()
NS40, NS41 = "http://maven.apache.org/POM/4.0.0", "http://maven.apache.org/POM/4.1.0"
head_end = pom.index(">", pom.index("<project")) + 1
head, rest = pom[:head_end], pom[head_end:]
mv = lambda text, v: text.replace("<modelVersion>4.0.0</modelVersion>", f"<modelVersion>{v}</modelVersion>", 1)
if name == "ns41":            # a Maven 4 pom as `mvn` 4 writes it
    head = head.replace(NS40, NS41).replace("maven-4.0.0.xsd", "maven-4.1.0.xsd"); rest = mv(rest, "4.1.0")
elif name == "mv41":          # the model raised, the header left as it was
    rest = mv(rest, "4.1.0")
elif name == "ns41-nomv":     # the 4.1.0 namespace and no <modelVersion>
    head = head.replace(NS40, NS41).replace("maven-4.0.0.xsd", "maven-4.1.0.xsd")
    rest = re.sub(r"\s*<modelVersion>4.0.0</modelVersion>", "", rest, count=1)
elif name == "mv41-bare":     # the model raised, no namespace at all
    head = re.sub(r"<project[^>]*>", "<project>", head); rest = mv(rest, "4.1.0")
elif name == "ns41-mv40":     # the 4.1.0 namespace over a 4.0.0 model: a Maven 3 pom
    head = head.replace(f'xmlns="{NS40}"', f'xmlns="{NS41}"')
elif name == "schema41":      # only xsi:schemaLocation names 4.1.0
    head = head.replace(f'xsi:schemaLocation="{NS40} https://maven.apache.org/xsd/maven-4.0.0.xsd"',
                        f'xsi:schemaLocation="{NS41} https://maven.apache.org/xsd/maven-4.1.0.xsd"')
elif name == "comment41":     # a comment names the namespace
    rest = "\n  <!-- TODO: move to http://maven.apache.org/POM/4.1.0 once CI has Maven 4 -->" + rest
if os.environ.get("SHAPE") == "transitive":
    block = re.search(r"\s*<dependency>\s*<groupId>io\.midadi2</groupId>.*?</dependency>", rest, re.S).group(0)
    rest = rest.replace(block, "\n    <dependency>\n      <groupId>dev.socket.row</groupId>\n      <artifactId>wrapper</artifactId>\n      <version>1.0</version>\n    </dependency>", 1)
open("pom.xml", "w").write(head + rest)
PY
    git init -q . && git add -A . >/dev/null 2>&1 && git -c user.name=r -c user.email=r@example.invalid commit -q -m base >/dev/null )
  out=$("$HERE/../bench/sp.sh" maven "$R/repo" scan --json 2>"$R/scan.err"); rc=$?
  echo "$out" > "$R/scan.json"
  echo "== $name"
  echo "  pom:      $(grep -o '<project[^>]*>' "$R/repo/pom.xml" | head -1 | sed 's/ xmlns:xsi="[^"]*"//' | cut -c1-150) $(grep -o '<modelVersion>[^<]*</modelVersion>' "$R/repo/pom.xml" | head -1)"
  echo "  scan:     exit $rc  $(python3 - "$R/scan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ev = {}
for e in d.get("events", []):
    k = e.get("action", "?") + ("/" + e["errorCode"] if e.get("errorCode") else "")
    ev[k] = ev.get(k, 0) + 1
print("events", ev, "| warnings:", ", ".join(sorted({w.get("code", "?") for w in d.get("warnings", [])})) or "none")
seen = set()
for src in (d.get("warnings", []), d.get("events", [])):
    for w in src:
        text = w.get("detail") or w.get("message") or w.get("reason") or ""
        if ("Maven 4" in text or "dependencyManagement" in text or "selects" in text) and text not in seen:
            seen.add(text); print("            says:", text[:300])
PY
)"
  echo "  pom.xml:  $(cd "$R/repo" && if git diff --quiet -- pom.xml; then echo unchanged; else echo "changed ($(git diff --numstat -- pom.xml | cut -f1,2 | tr '\t' '/') lines +/-)"; fi); other files: $(cd "$R/repo" && git status --short | grep -v ' pom.xml$' | awk '{print $2}' | tr '\n' ' ')"
done
