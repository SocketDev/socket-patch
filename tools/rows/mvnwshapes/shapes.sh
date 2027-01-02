#!/bin/bash
# shapes.sh <work dir> [port]
# What the real Maven Wrapper makes of each `distributionUrl` shape the two
# readers in core are asked about (README.md). Writes
# <work>/shapes/<shape>.properties, serves two real Maven distributions under
# several file names on 127.0.0.1, generates an `only-script` and a `bin`
# (maven-wrapper.jar) wrapper with maven-wrapper-plugin, and runs
# `./mvnw -v` once per shape and wrapper type with an empty MAVEN_USER_HOME.
# Prints one line per run: the Maven the wrapper started, or its error.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); PORT=${2:-8791}
M3=${M3:-3.9.11}; M4=${M4:-4.0.0-rc-7}
CENTRAL=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven
B=http://127.0.0.1:$PORT
mkdir -p "$W/dist" "$W/shapes"

# ---- the distributions, under the names the shapes ask for
for v in "$M3" "$M4"; do
  [ -s "$W/dist/apache-maven-$v-bin.zip" ] || curl -fsSL "$CENTRAL/$v/apache-maven-$v-bin.zip" -o "$W/dist/apache-maven-$v-bin.zip" || exit 2
  [ -s "$W/dist/apache-maven-$v-bin.tar.gz" ] || curl -fsSL "$CENTRAL/$v/apache-maven-$v-bin.tar.gz" -o "$W/dist/apache-maven-$v-bin.tar.gz" || exit 2
  cp -f "$W/dist/apache-maven-$v-bin.zip" "$W/dist/apache-maven-$v.zip"      # no -bin
  cp -f "$W/dist/apache-maven-$v-bin.zip" "$W/dist/maven-$v.zip"             # a mirror's own name
done
mkdir -p "$W/dist/apache-maven-$M3"
cp -f "$W/dist/apache-maven-$M4-bin.zip" "$W/dist/apache-maven-$M3/apache-maven-$M4-bin.zip"

# ---- the shapes
s() { printf "$2" > "$W/shapes/$1.properties"; }
s 01-default-3          "distributionUrl=$B/apache-maven-$M3-bin.zip\n"
s 02-default-4          "distributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 03-tar-gz-4           "distributionUrl=$B/apache-maven-$M4-bin.tar.gz\n"
s 04-escaped-colons-4   "distributionUrl=http\\\\://127.0.0.1\\\\:$PORT/apache-maven-$M4-bin.zip\n"
s 05-spaces-around-eq-4 "distributionUrl = $B/apache-maven-$M4-bin.zip\n"
s 06-colon-separator-4  "distributionUrl: $B/apache-maven-$M4-bin.zip\n"
s 07-crlf-4             "wrapperVersion=3.3.4\r\ndistributionUrl=$B/apache-maven-$M4-bin.zip\r\n"
s 08-continuation-4     "distributionUrl=\\\\\n  $B/apache-maven-$M4-bin.zip\n"
s 09-twice-3-then-4     "distributionUrl=$B/apache-maven-$M3-bin.zip\ndistributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 10-twice-4-then-3     "distributionUrl=$B/apache-maven-$M4-bin.zip\ndistributionUrl=$B/apache-maven-$M3-bin.zip\n"
s 11-mirror-name-4      "distributionUrl=$B/maven-$M4.zip\n"
s 12-no-bin-4           "distributionUrl=$B/apache-maven-$M4.zip\n"
s 13-query-4            "distributionUrl=$B/apache-maven-$M4-bin.zip?token=x\n"
s 14-trailing-space-4   "distributionUrl=$B/apache-maven-$M4-bin.zip \n"
s 15-bom-first-line-4   "\xef\xbb\xbfdistributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 16-bom-then-comment-4 "\xef\xbb\xbf# a comment\ndistributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 17-leading-space-4    "  distributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 18-tab-separator-4    "distributionUrl\t$B/apache-maven-$M4-bin.zip\n"
s 19-version-dir-4      "distributionUrl=$B/apache-maven-$M3/apache-maven-$M4-bin.zip\n"
s 20-commented-3-live-4 "#distributionUrl=$B/apache-maven-$M3-bin.zip\ndistributionUrl=$B/apache-maven-$M4-bin.zip\n"
s 21-mirror-name-3      "distributionUrl=$B/maven-$M3.zip\n"
s 22-no-bin-3           "distributionUrl=$B/apache-maven-$M3.zip\n"
s 23-query-3            "distributionUrl=$B/apache-maven-$M3-bin.zip?token=x\n"
s 24-fragment-4         "distributionUrl=$B/apache-maven-$M4-bin.zip#x\n"
s 25-upper-zip-4        "distributionUrl=$B/apache-maven-$M4-bin.ZIP\n"
cp -f "$W/dist/apache-maven-$M4-bin.zip" "$W/dist/apache-maven-$M4-bin.ZIP"

[ "${SHAPES_ONLY:-}" = 1 ] && exit 0

# ---- the server
(cd "$W/dist" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 >"$W/server.log" 2>&1) &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 1

# ---- the two wrappers
for type in only-script bin; do
  p="$W/proj-$type"
  if [ ! -x "$p/mvnw" ]; then
    mkdir -p "$p"
    cat > "$p/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.socket.row</groupId>
  <artifactId>shapes</artifactId>
  <version>1</version>
  <packaging>pom</packaging>
</project>
POM
    (cd "$p" && mvn -B -ntp -N org.apache.maven.plugins:maven-wrapper-plugin:${WRAPPER:-3.3.4}:wrapper -Dtype=$type >"$W/wrapper-$type.log" 2>&1) || { echo "wrapper:wrapper failed for $type"; tail -5 "$W/wrapper-$type.log"; }
    cp "$p/.mvn/wrapper/maven-wrapper.properties" "$W/generated-$type.properties"
  fi
done

# ---- the runs
for f in "$W"/shapes/*.properties; do
  shape=$(basename "$f" .properties)
  for type in only-script bin; do
    p="$W/proj-$type"; home="$W/home-$type-$shape"
    rm -rf "$home"
    cp "$f" "$p/.mvn/wrapper/maven-wrapper.properties"
    out=$(cd "$p" && MAVEN_USER_HOME="$home" MVNW_VERBOSE=false timeout 300 ./mvnw -v 2>&1); code=$?
    line=$(printf '%s\n' "$out" | grep -m1 -E '^Apache Maven ' | sed 's/ (.*//')
    [ -n "$line" ] || line="exit $code: $(printf '%s\n' "$out" | grep -v '^$' | tail -1 | cut -c1-150)"
    printf 'MVNW %-24s %-12s %s\n' "$shape" "$type" "$line"
    rm -rf "$home"
  done
done
