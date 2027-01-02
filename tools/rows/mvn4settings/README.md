# mvn4settings: what a Maven 4 build is configured by, and what a hosted scan reads

Rows for #3172 (the settings options Maven 4 adds) and for the 01-02 comment
on #2702 (Maven 4's properties files). Real Maven 4.0.0-rc-7
(`scripts/install-maven.sh 4.0.0-rc-7 <dir>` in the repository) and 3.9.11.

Set up (see `../bench/README.md`): `ROWS_HOME` holds `sp-main` and
`fx/maven.serve.log`, the output of `socket-patch-bench serve maven/hosted`.
Then, once:

```
cp -r <fixture home>/.m2/repository $REAL
(cd <a copy of the fixture> && $MVN4 -B -ntp -Dmaven.repo.local=$REAL dependency:list)   # fetches the plugin
find $REAL -name _remote.repositories -delete
(cd $REAL && python3 -m http.server 19473 --bind 127.0.0.1 &)                           # the mirror
```

The mirror serves `$REAL`: every artifact of the build and the dependency
plugin, and not the patched version. A mirror at a closed port serves nothing,
so the build before the scan fails too and the row says nothing.

```
ROWS_HOME=… ROWS=<scratch> MVN4=<launcher> REAL=… MIRROR_URL=http://127.0.0.1:19473 ./rows.sh [variant...]
WRAPPER=none … ./rows.sh s is ps long-is          # no Maven Wrapper
BIN=<another binary> … ./rows.sh                  # a fix
… ./userprops.sh [variant...]
```

## rows.sh: `ci/settings.xml` (one mirror, `corp`, of `*`) named by each option

01-02 11Z, 585a105 (`rows-585a105.txt`, `rows-nowrapper-585a105.txt`):

| How the file is named | Maven 4.0.0-rc-7 | Maven 3.9.11 | Scan on `main` | Maven 4 build after | With the fix |
|---|---|---|---|---|---|
| nothing (control) | not read | not read | applied | asks the `socket-patch-<uuid>` repository | the same |
| `-s`, `--settings=` | user settings | user settings | skipped, `redirect_maven_mirror_captures_repository` | BUILD SUCCESS | the same |
| `-gs`, `--global-settings=` | installation settings | global settings | skipped | BUILD SUCCESS | the same |
| `-is`, `--install-settings=` | installation settings | does not start | **applied** | **BUILD FAILURE: "Could not find artifact …-socket.5919d066 in corp"** | skipped; BUILD SUCCESS |
| `-ps`, `--project-settings=` | project settings | does not start | **applied** | **BUILD FAILURE**, the same | skipped; BUILD SUCCESS |
| `MAVEN_ARGS="-is <path>"` | installation settings | does not start | **applied** | **BUILD FAILURE**, the same | skipped; BUILD SUCCESS |

`rollback` after the `-is` row exits 0 and the build passes again.

Measured beside the rows (`mvn -X validate`, "Reading installation settings
from …"): `-is` wins over `-gs` in either order; `-ps` takes the place of
`.mvn/settings.xml`; `-is<path>`, `-ps<path>` and `-is <path>` on one line
are "Unrecognized option" and Maven does not start; a named file that is
missing stops Maven too ("The specified installation settings file does not
exist").

`zz_red.rs` is the unit test as it ran red on 585a105 (for the end of the
`tests` module of `crawlers/maven_crawler/settings_mirrors.rs`).

## userprops.sh: `.mvn/maven-user.properties`

Maven 4's `conf/maven-user.properties` includes
`${maven.user.conf}/maven-user.properties` and
`${maven.project.conf}/maven-user.properties` (and a `maven.properties` beside
each); `conf/maven-system.properties` defines `maven.project.settings`,
`maven.installation.settings` and `maven.user.settings`. No file under
`crates/` names either properties file.

01-02 11Z, 585a105 (`userprops-585a105.txt`); the patched dependency is
declared at `${dep.version}`:

| Variant | The file | The pom's `<properties>` | Scan | Maven 4 build after | `vex` |
|---|---|---|---|---|---|
| version | `.mvn/maven-user.properties`: `dep.version=1.21.11` | 1.21.11 | **applied** (rewrites the pom's property) | **resolves 1.21.11** | **`not_affected`** |
| home | `~/.m2/maven-user.properties`, the same | 1.21.11 | **applied** | **resolves 1.21.11** | **`not_affected`** |
| older | `.mvn/maven-user.properties` | 1.21.10 | no event | resolves 1.21.11 | exit 2 |
| only | `.mvn/maven-user.properties` | nothing | skipped (`redirect_maven_dep_unpinned`, `redirect_maven_selection_undetermined`) | resolves 1.21.11 | exit 2 |
| config (control) | `.mvn/maven.config`: `-Ddep.version=1.21.11` | 1.21.11 | applied (rewrites the `<version>`) | asks the `socket-patch-<uuid>` repository | `not_affected` |
| settings | `.mvn/maven-user.properties`: `maven.project.settings=${session.rootDirectory}/ci/settings.xml` | — | **applied** | **BUILD FAILURE**, "… in corp" | `not_affected` |

## Gotchas

- **A `-Duser.home=` on Maven 4's command line does not move its user
  configuration** (`~/.m2/settings.xml`, `~/.m2/maven-user.properties`): it
  is read before the arguments. Set it through `MAVEN_OPTS`. The first `home`
  row passed it on the command line and read as clean.
- Behind a mirror of `*` the `dependency` plugin prefix is not found (the
  prefix metadata is asked of the mirror): call the plugin by its full
  coordinates.
- Delete `*.lastUpdated` and `resolver-status.properties` from `$REAL`
  between builds, or a failed lookup is remembered for the next row.
- The bench's stand-in serves no Maven artifact: a build that reaches the
  `socket-patch-<uuid>` repository fails there. The rows compare which
  repository, or which version, Maven asks for.
- `vex --json` needs `--output`; the rows read the document from stdout of a
  plain `vex`.
