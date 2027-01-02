# mvn4model: which root poms the Maven selection model calls Maven 4

Rows for #3165. `crawlers/maven_selection.rs` gives no answer for a Maven 4
build (its dependency management is not modelled) and tells one by the text
`maven.apache.org/POM/4.1.0` anywhere in the root pom. Every other reader
asks `formats/maven/declared_maven.rs`, which reads the pom's model.

The bench's Maven fixture and stand-in (`../bench/README.md`: `ROWS_HOME`
holds `sp-main` and `fx/maven.serve.log`; `ROWS` is a scratch directory;
`BIN` names another binary):

```
./rows.sh [variant...]                      # the patched artifact declared by the project
SHAPE=transitive ./rows.sh [variant...]     # brought in by dev.socket.row:wrapper:1.0 only
MVN4=<mvn 4 launcher> ./harm.sh [variant...]   # a build Maven 3 and Maven 4 resolve differently
```

Variants: `control` (a 4.0.0 pom), `ns41` (the 4.1.0 namespace and model),
`ns41-nomv` (the namespace, no `<modelVersion>`), `mv41` (`<modelVersion>4.1.0`
under the 4.0.0 namespace), `mv41-bare` (no namespace at all), `ns41-mv40`
(the 4.1.0 namespace over a 4.0.0 model), `schema41` (`xsi:schemaLocation`
alone names 4.1.0), `comment41` (a comment names the namespace).

01-02 01Z, 585a105, Maven 3.9.11 and 4.0.0-rc-7 (`scripts/install-maven.sh`):

| Variant | Maven 3.9.11 | Maven 4.0.0-rc-7 | Shared reader | `SHAPE=transitive` scan on `main` | With the fix |
|---|---|---|---|---|---|
| control | builds | builds | not Maven 4 | applied (a `<dependencyManagement>` pin) | the same |
| ns41 | refuses the model | builds | Maven 4 | skipped, `redirect_maven_selection_undetermined` | the same |
| ns41-nomv | "'modelVersion' is missing" | builds | Maven 4 | skipped | the same |
| mv41 | refuses the model | builds | Maven 4 | **applied** | skipped |
| mv41-bare | refuses the model | "Invalid namespace '' for model version 4.1.0" | Maven 4 | applied | not run (no Maven builds it) |
| ns41-mv40 | builds | not run | not Maven 4 | **skipped: "the project builds with Maven 4"** | applied |
| schema41 | builds | not run | not Maven 4 | **skipped** | applied |
| comment41 | builds | not run | not Maven 4 | **skipped** | applied |

With the artifact declared by the project (no `SHAPE`), every variant is
rewritten where the declaration stands: only the `<dependencyManagement>`
pin waits for the selection. In the `mv41` run the rewriter writes
`${session.rootDirectory}` into `.mvn/maven.config` (the spelling for a
project that declares Maven 4) while the selection models it as Maven 3.

`harm.sh`: the project depends on `dev.socket.row:managing:1.0`, whose pom
manages `io.midadi2:bech2-client` to 3.3.8 and depends on
`dev.socket.row:mid:1.0`, which depends on 3.3.7 (the patch's base).

| Variant | Before: Maven 3 / Maven 4 | Scan on `main` | After: Maven 4 | With the fix |
|---|---|---|---|---|
| control | 3.3.7 / 3.3.8 | applied | 3.3.7-socket.07ea3d34 | the same (nothing in the checkout declares Maven 4: the docs' "declare it") |
| ns41, ns41-nomv | no build / 3.3.8 | skipped | 3.3.8 | the same |
| mv41 | no build / 3.3.8 | **applied** | **3.3.7-socket.07ea3d34** | skipped; 3.3.8 |

- The stand-in serves no maven2 artifact. For the "after" column `harm.sh`
  puts a copy of the 3.3.7 jar and pom in the probe's local repository as
  the suffixed version and turns the Trusted Checksums check off on the
  probe's command line.
- The probe's local repository is a copy of the fixture's without its
  `_remote.repositories` files: Maven 4 does not take the fixture's
  `central` markers for its own Central and asks Central for each artifact.
- `resolves` counts only `[INFO]` lines of a build that ended in
  `BUILD SUCCESS`. A first version took the coordinates out of an error
  message and printed a version for a build that had failed.
- `zz_wrapper_readers_probe.rs` (for the end of
  `crawlers/maven_selection/tests.rs`, `--nocapture zz_probe_wrapper_readers`):
  the two readers of the wrapper's `distributionUrl` on 17 files. They agree
  on ten (the default line, a release candidate, `https\://`, ` = `, `:`,
  CRLF, `.tar.gz`, a trailing space, mvnd) and differ on seven: a
  continuation line, the key twice in either order, a mirror's own file
  name, a name without `-bin`, a query string, a BOM.
