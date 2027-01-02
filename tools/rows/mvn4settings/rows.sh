#!/bin/bash
# rows.sh [variant...]
# The bench's Maven fixture, its settings file named in .mvn/maven.config by each option a Maven
# takes, under a hosted scan. ci/settings.xml declares one mirror, `corp`, of `*`.
# ROWS_HOME holds sp-main and fx/maven.serve.log (see ../bench/README.md); ROWS is a scratch dir;
# MVN4 is a Maven 4 launcher, MVN3 a Maven 3.9 one (default: mvn).
# WRAPPER=4 (default) pins Maven 4.0.0-rc-7 in the wrapper's properties; WRAPPER=none writes none.
# REAL, when set, is a local repository that holds the fixture's artifacts and the dependency
# plugin (warm it once: `$MVN4 -Dmaven.repo.local=$REAL dependency:list` in a copy of the fixture,
# then delete its _remote.repositories files); with it each row builds before and after the scan
# (the plugin by its full coordinates: behind a mirror of `*` the `dependency` prefix is not found).
# MIRROR_URL is the mirror's URL (default: a closed port). A mirror that answers: `python3 -m
# http.server <port> --bind 127.0.0.1` in $REAL, which holds everything but the patched version.
# Variant env-is has no maven.config: MAVEN_ARGS names the file, for the scan and for the builds.
# The builds take the fixture's home through MAVEN_OPTS: Maven 4 does not move its user
# configuration for a -Duser.home on the command line.
# Prints, per variant: which settings files each Maven says it reads (-X validate), the scan's exit
# code, its events and warning codes, whether pom.xml changed, the mirror sentence if any, and
# where the Maven 4 build then asks for the patched artifact.
set -u; HERE=$(cd "$(dirname "$0")" && pwd)
S=${ROWS_HOME:?}; ROWS=${ROWS:?}; MVN4=${MVN4:?}; MVN3=${MVN3:-mvn}; WRAPPER=${WRAPPER:-4}
FX=$(sed -n 's/^# fixture: //p' "$S/fx/maven.serve.log" | head -1)
FXHOME=$(dirname "$FX")/home
reads() { # reads <mvn> <project>: the settings files Maven names, or why it did not start
  local out; out=$( cd "$2" && MAVEN_OPTS="-Duser.home=$FXHOME" "$1" -B -X -o validate 2>&1 | grep -v 'Picked up' )
  local got; got=$(printf '%s\n' "$out" | grep -oE "Reading (installation|global|project|user) settings from '?[^']*" | sed "s#$2/##; s#$FXHOME#~#; s#Reading ##; s# settings from '\{0,1\}#=#" | grep -E '=ci/' | tr '\n' ' ')
  if printf '%s\n' "$out" | grep -q 'BUILD SUCCESS'; then echo "${got:-neither file}"; else echo "does not start: $(printf '%s\n' "$out" | grep -E 'ERROR|Unrecognized|Unable' | head -1 | cut -c1-160)"; fi
}
build() { # build <project>: the build's end, and the repository it asked for the patched version
  find "$REAL" \( -name '*.lastUpdated' -o -name resolver-status.properties \) -delete 2>/dev/null
  local plugin; plugin=$(ls "$REAL/org/apache/maven/plugins/maven-dependency-plugin" | grep -v xml | head -1)
  local out; out=$( cd "$1" && MAVEN_ARGS="${ROW_MAVEN_ARGS:-}" MAVEN_OPTS="-Duser.home=$FXHOME" "$MVN4" -B -ntp -Dmaven.repo.local="$REAL" org.apache.maven.plugins:maven-dependency-plugin:$plugin:list 2>&1 | grep -v 'Picked up' )
  local end; end=$(printf '%s\n' "$out" | grep -oE 'BUILD (SUCCESS|FAILURE)' | head -1)
  local asked; asked=$(printf '%s\n' "$out" | grep -E 'ERROR' | grep -oE '[a-z0-9.]+:[a-z0-9-]+:(jar|pom):[^ ]*socket[^ ]* (in|from/to) [^ ]+ \([^)]*\)' | head -1)
  if [ "$end" = "BUILD SUCCESS" ]; then echo "$end"; else echo "${end:-no end line}; ${asked:-no patched version asked for: $(printf '%s\n' "$out" | grep -E 'ERROR' | sed -n 2p | cut -c1-200)}"; fi
}
[ $# -eq 0 ] && set -- control s gs is ps long-s long-gs long-is long-ps env-is
for name in "$@"; do
  R=$ROWS/$name; rm -rf "$R"; mkdir -p "$R"; cp -r "$FX" "$R/repo"
  ( cd "$R/repo" && rm -rf .git && mkdir -p .mvn ci
    if [ "$WRAPPER" = 4 ]; then mkdir -p .mvn/wrapper
      printf 'distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n' > .mvn/wrapper/maven-wrapper.properties; fi
    printf "<settings>\n  <mirrors>\n    <mirror>\n      <id>corp</id>\n      <mirrorOf>*</mirrorOf>\n      <url>${MIRROR_URL:-http://127.0.0.1:9/repo}</url>\n    </mirror>\n  </mirrors>\n</settings>\n" > ci/settings.xml
    case $name in
      control|env-is) ;;
      s|gs|is|ps) printf -- '-%s\nci/settings.xml\n' "$name" > .mvn/maven.config ;;
      long-s)  printf -- '--settings=ci/settings.xml\n' > .mvn/maven.config ;;
      long-gs) printf -- '--global-settings=ci/settings.xml\n' > .mvn/maven.config ;;
      long-is) printf -- '--install-settings=ci/settings.xml\n' > .mvn/maven.config ;;
      long-ps) printf -- '--project-settings=ci/settings.xml\n' > .mvn/maven.config ;;
      *) echo "unknown variant $name" >&2; exit 2 ;;
    esac
    git init -q . && git add -A . >/dev/null 2>&1 && git -c user.name=r -c user.email=r@example.invalid commit -q -m base >/dev/null )
  echo "== $name: maven.config: $(if [ -f "$R/repo/.mvn/maven.config" ]; then tr '\n' ' ' < "$R/repo/.mvn/maven.config"; else echo none; fi)"
  ROW_MAVEN_ARGS=; [ "$name" = env-is ] && ROW_MAVEN_ARGS="-is $R/repo/ci/settings.xml"
  export MAVEN_ARGS="$ROW_MAVEN_ARGS"
  echo "  Maven 4 reads:  $(reads "$MVN4" "$R/repo")"
  echo "  Maven 3 reads:  $(reads "$MVN3" "$R/repo")"
  unset MAVEN_ARGS
  [ -n "${REAL:-}" ] && echo "  build before:   $(build "$R/repo")"
  out=$(EXTRA_ENV="MAVEN_ARGS='$ROW_MAVEN_ARGS'" "$HERE/../bench/sp.sh" maven "$R/repo" scan --json 2>"$R/scan.err"); rc=$?
  echo "$out" > "$R/scan.json"
  echo "  scan:           exit $rc  $(python3 - "$R/scan.json" <<'PY'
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
        if "mirror" in text.lower() and text not in seen:
            seen.add(text); print("                  says:", text[:260])
PY
)"
  echo "  pom.xml:        $(cd "$R/repo" && if git diff --quiet -- pom.xml; then echo unchanged; else echo "changed ($(git diff --numstat -- pom.xml | cut -f1,2 | tr '\t' '/') lines +/-), $(grep -c '<id>socket-patch-' pom.xml) socket-patch repositories"; fi); other files: $(cd "$R/repo" && git status --short | grep -v ' pom.xml$' | awk '{print $2}' | tr '\n' ' ')"
  [ -n "${REAL:-}" ] && echo "  build after:    $(build "$R/repo")"
done
