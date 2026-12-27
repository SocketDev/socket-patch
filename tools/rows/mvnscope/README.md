# mvnscope: what a Maven project scan asks about, against what real Maven builds

Rows for #3105 (a version a `-D` or a profile changes) and #3106 (a scan in a module directory).
The scope of the Maven local repository is the one discovery that models a build instead of
reading a lock or an installed tree, so each row prints two things: the jars on real Maven's
classpath, and the purls `scan` sends to a stand-in patch API that knows no patch.

```
python3 emptyapi.py 18811 /tmp/api.log &          # logs each batch (4000 bytes of it)
export ROWS=<scratch dir> SP=<socket-patch binary> PORT=18811 LOG=/tmp/api.log
./pomrow.sh control poms/plain-prop.xml commons-io/commons-io
./pomrow.sh config  poms/plain-prop.xml commons-io/commons-io -Dio.version=2.15.1
./pomrow.sh profile-default poms/profile-default.xml commons-io/commons-io
./pomrow.sh profile-P poms/profile-P.xml commons-io/commons-io -Pnew
./pomrow.sh profile-dm poms/profile-dm.xml commons-io/commons-io       # a profile's dependencyManagement
./pomrow.sh profile-dep poms/profile-dep.xml commons-io/commons-io     # clean: both versions asked
SETTINGS=settings.xml ./pomrow.sh settings poms/plain-prop.xml commons-io/commons-io --settings=.mvn/settings.xml
MA=-Dio.version=2.15.1 ./pomrow.sh mavenargs poms/plain-prop.xml commons-io/commons-io
./pomrow.sh boot poms/boot-override.xml org/yaml/snakeyaml             # clean: a child's property over its parent's
./endrow.sh $ROWS/config 2.11.0       # apply, apply --check, vex, then the jar Maven reads
./modrow.sh plain no                  # the two-pom reactor: scan at the root and in svc/
./modrow.sh installed yes             # after `mvn install`; then edit the root pom and scan again
./relrow.sh rel-repo repo             # the parent in a sibling directory; `app` for a checkout of its own
```

- The first build of a row needs both `commons-io` jars: run `control` and `config` once online,
  then set `WARM=$ROWS/config/home` and every later row copies that repository and runs Maven
  offline. Maven Central answers a burst of requests with a rate-limit page, so do not sample it
  in bulk.
- `endrow.sh` stages the record with `../mvnlayout/stagejar.py`.
- A row's `cached:` line lists version directories that hold a pom and no jar too (the plugins'
  dependencies); the scan asks about those as well.
- Maven takes `user.home` from the JVM: each row passes `-Duser.home` in `MAVEN_OPTS`.
