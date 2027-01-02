#!/bin/bash
# userprops.sh [variant...]
# Maven 4 reads user properties from <root>/.mvn/maven-user.properties (conf/maven-user.properties
# of the distribution includes it). The bench's Maven fixture with one of them, under a hosted scan.
#   version: the patched dependency's version is ${dep.version}; the pom's <properties> and the
#            file both say the base version
#   settings: the file names the project settings (maven.project.settings=ci/settings.xml), which
#            declare a mirror of `*`
#   only:    as `version`, and the pom's <properties> do not define dep.version
#   older:   as `version`, and the pom's <properties> say 1.21.10 (no patch; not in the repository)
#   home:    as `version`, the property in <user home>/.m2/maven-user.properties instead
#   config:  the control for `version`: the same property as a -D line of .mvn/maven.config
# Environment as rows.sh (ROWS_HOME, ROWS, MVN4, REAL, MIRROR_URL).
set -u; HERE=$(cd "$(dirname "$0")" && pwd)
S=${ROWS_HOME:?}; ROWS=${ROWS:?}; MVN4=${MVN4:?}; REAL=${REAL:?}
FX=$(sed -n 's/^# fixture: //p' "$S/fx/maven.serve.log" | head -1); FXHOME=$(dirname "$FX")/home
G=com.maasas5.celotaas8; A=elso5-common; V=1.21.11
build() {
  find "$REAL" \( -name '*.lastUpdated' -o -name resolver-status.properties \) -delete 2>/dev/null
  local plugin; plugin=$(ls "$REAL/org/apache/maven/plugins/maven-dependency-plugin" | grep -v xml | head -1)
  local out; out=$( cd "$1" && MAVEN_OPTS="-Duser.home=${ROWHOME:-$FXHOME}" "$MVN4" -B -ntp -Dmaven.repo.local="$REAL" org.apache.maven.plugins:maven-dependency-plugin:$plugin:list -DincludeArtifactIds=$A 2>&1 | grep -v 'Picked up' )
  local end; end=$(printf '%s\n' "$out" | grep -oE 'BUILD (SUCCESS|FAILURE)' | head -1)
  local got; got=$(printf '%s\n' "$out" | grep -E "^\[INFO\] +$G:$A:jar:" | grep -o "$A:jar:[^: ]*" | sort -u | sed 's/.*:jar://' | tr '\n' ' ')
  local asked; asked=$(printf '%s\n' "$out" | grep -E 'ERROR' | grep -oE "$A:(jar|pom):[^ ]* (in|from/to) [^ ]+ \([^)]*\)" | head -1)
  echo "${end:-no end line}; resolves: ${got:-nothing}${asked:+; asked: $asked}"
}
[ $# -eq 0 ] && set -- version only older home config settings
for name in "$@"; do
  R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R"; cp -r "$FX" "$R/repo"
  ( cd "$R/repo" && rm -rf .git && mkdir -p .mvn/wrapper ci
    printf 'distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n' > .mvn/wrapper/maven-wrapper.properties
    case $name in
      version|config|only|older|home)
        python3 - "$G" "$A" "$V" "$name" <<'PY'
import re, sys
g, a, v, name = sys.argv[1:]
pom = open("pom.xml").read()
pom = re.sub(rf"(<groupId>{re.escape(g)}</groupId>\s*<artifactId>{re.escape(a)}</artifactId>\s*<version>){re.escape(v)}(</version>)", r"\g<1>${dep.version}\g<2>", pom, count=1)
if name != "only":
    pom = pom.replace("<properties>", f"<properties>\n    <dep.version>{'1.21.10' if name == 'older' else v}</dep.version>", 1)
assert "${dep.version}" in pom
open("pom.xml", "w").write(pom)
PY
        case $name in
          config) printf -- '-Ddep.version=%s\n' "$V" > .mvn/maven.config ;;
          home) mkdir -p "$R/home/.m2"; printf 'dep.version=%s\n' "$V" > "$R/home/.m2/maven-user.properties" ;;
          *) printf 'dep.version=%s\n' "$V" > .mvn/maven-user.properties ;;
        esac ;;
      settings)
        printf "<settings>\n  <mirrors>\n    <mirror>\n      <id>corp</id>\n      <mirrorOf>*</mirrorOf>\n      <url>${MIRROR_URL:-http://127.0.0.1:9/repo}</url>\n    </mirror>\n  </mirrors>\n</settings>\n" > ci/settings.xml
        printf 'maven.project.settings=${session.rootDirectory}/ci/settings.xml\n' > .mvn/maven-user.properties ;;
    esac
    git init -q . && git add -A . >/dev/null 2>&1 && git -c user.name=r -c user.email=r@example.invalid commit -q -m base >/dev/null )
  ROWHOME=$FXHOME; EXTRA_ENV=
  if [ "$name" = home ]; then ROWHOME=$R/home; cp -r "$FXHOME/." "$R/home/"; EXTRA_ENV="HOME='$R/home' USERPROFILE='$R/home'"; fi
  export EXTRA_ENV
  echo "== $name: $([ "$name" = home ] && echo "~/.m2/maven-user.properties: $(tr '\n' ' ' < "$R/home/.m2/maven-user.properties")"; cd "$R/repo" && for f in .mvn/maven-user.properties .mvn/maven.config; do [ -f $f ] && echo "$f: $(tr '\n' ' ' < $f)"; done)"
  echo "  build before:   $(build "$R/repo")"
  out=$("$HERE/../bench/sp.sh" maven "$R/repo" scan --json 2>"$R/scan.err"); rc=$?
  echo "$out" > "$R/scan.json"
  echo "  scan:           exit $rc  $(python3 - "$R/scan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
ev = {}
for e in d.get("events", []):
    k = e.get("action", "?") + ("/" + e["errorCode"] if e.get("errorCode") else "")
    ev[k] = ev.get(k, 0) + 1
print("events", ev, "| warnings:", ", ".join(sorted({w.get("code", "?") for w in d.get("warnings", [])})) or "none")
PY
)"
  echo "  changed:        $(cd "$R/repo" && git status --short | awk '{print $2}' | tr '\n' ' '); pom: $(cd "$R/repo" && git diff -U0 -- pom.xml | grep -E '^[+-] ' | grep -E 'dep.version|<version>' | tr -s ' ' | tr '\n' ' ' | cut -c1-200)"
  echo "  build after:    $(build "$R/repo")"
  v=$("$HERE/../bench/sp.sh" maven "$R/repo" vex 2>"$R/vex.err"); echo "  vex:            exit $?  $(printf '%s' "$v" | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
except Exception:
    print("no document"); sys.exit()
for s in d.get("statements", []):
    ids=[p.get("@id","?") for p in s.get("products",[])]
    subs=[c.get("@id","?") for p in s.get("products",[]) for c in p.get("subcomponents",[])]
    print(s.get("status"), "|", (s.get("vulnerability") or {}).get("name"), "|", ", ".join(subs or ids)[:150], "|", (s.get("impact_statement") or s.get("justification") or "")[:120])
if not d.get("statements"): print("no statement")' | head -3 | tr '\n' ';'; sed -n 1,2p "$R/vex.err" | cut -c1-160 | tr '\n' ' ')"
done
