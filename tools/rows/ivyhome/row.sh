#!/bin/bash
# row.sh <work-dir> <cli> <port> <home-name>: agent mode over an sbt project on Ivy whose
# -Dsbt.ivy.home (in SBT_OPTS) is <work-dir>/<row>/<home-name>. The Ivy cache is made by hand
# (one ivy-1.xml, one jar: javax.inject:javax.inject:1); no sbt runs. ../emptyapi.py on <port>
# logs the batch query, so the row shows whether the crawler found the package.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd)/row-$4-$(date +%s%N); SP=$2; PORT=$3; HOMENAME=$4
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
M=$W/$HOMENAME/cache/javax.inject/javax.inject
mkdir -p $W/proj/project $W/h $M/jars
printf 'ThisBuild / useCoursier := false\nlibraryDependencies += "javax.inject" %% "javax.inject" %% "1"\n' > $W/proj/build.sbt
echo 'sbt.version=1.13.0' > $W/proj/project/build.properties
printf '<?xml version="1.0" encoding="UTF-8"?>\n<ivy-module version="2.0">\n  <info organisation="javax.inject" module="javax.inject" revision="1" status="release"/>\n</ivy-module>\n' > $M/ivy-1.xml
python3 -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('META-INF/MANIFEST.MF','Manifest-Version: 1.0\n'); z.close()" $M/jars/javax.inject-1.jar
(cd $W/proj && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init)
echo "== sbt.ivy.home=<work>/$HOMENAME (in SBT_OPTS)"
(cd $W/proj && HOME=$W/h SBT_OPTS="-Dsbt.ivy.home=$W/$HOMENAME" SOCKET_DEBUG=1 $SP scan --mode agent --yes --json $API > $W/scan.json 2> $W/scan.err; echo "  scan: exit $?")
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("  | status:", d.get("status"), "| scannedPackages:", d.get("scannedPackages"))' $W/scan.json
grep -i "skipping .* cache root" $W/scan.err | head -2 | cut -c1-260 | sed 's/^/  debug: /'
