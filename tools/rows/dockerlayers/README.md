# dockerlayers: the usual dependency layer of more tools after a scan

Rows for #2489's comment of 01-01 (L1705, L1706). A layer is the files its
`COPY` names, alone in an empty directory, then its `RUN`; then the same
with the other files the scan wrote copied first. Cargo: `../cargochef/`.

- `py.sh <work-dir> <cli> <port> <six wheel>`: Poetry (on `PATH`), PDM
  (`PDMV`, default 2.29.7) and Pipenv (`PEV`, default 2027.0.1) through
  `uvx`, `six` 1.16.0, `scan --mode vendored` against `../pypi/pyapi.py`
  started by the caller (`pyapi.py <port> <log> <wheel> six 1.16.0 six.py`).
  Layers: `poetry install --no-root`, `pdm sync --prod --no-self`,
  `pipenv sync` (the project's own virtualenv, never `--system`).
- `yarn1.sh <new-work-dir> <cli> <vendored|hosted>`: Yarn classic,
  `left-pad` 1.3.0 against `../hapi.py`, `yarn install --frozen-lockfile`
  on a cache of its own.

01-01 03Z, `main` 585a105: each vendored layer fails on the missing file
under `.socket/vendor` (Poetry, PDM, Pipenv: exit 1; Yarn 1.22.22: exit 1)
and installs the patched copy once `.socket/vendor` is copied. The hosted
Yarn layer passes with the pair alone.

## Yarn berry, Maven and Gradle (01-01 05Z; L1708 to L1710)

- `berry.sh <new-work-dir> <cli> <vendored|hosted> <yarn.js>`: Yarn berry
  (`npm i y4@npm:@yarnpkg/cli-dist@<v>`; its `bin/yarn.js`), `left-pad`
  1.3.0 against `../hapi.py` (`HAPI_BERRY`), the layer `COPY package.json
  yarn.lock .yarnrc.yml ./` then `yarn install --immutable`, a home and a
  cache of its own per layer. `CI` is unset for the row.
- `stagemember.py <project> <purl> <jar> <member> [uuid]`: a record that
  changes one member of an installed jar (the form the vendored Maven and
  Gradle suites stage). `vendor` then needs the suites' stand-in for the
  patch service: `../undofail/scratch_drive.rs` and `drive.sh`.
- `mvn.sh <new-work-dir> <repo>`: `javax.inject:javax.inject:1`, the layer
  `COPY pom.xml ./` then `mvn -B dependency:go-offline` (`GOAL`), each on a
  copy of a local repository that holds the plugins and the upstream jar
  (Central answers 429 after a few cold runs here). `ML` is `../mvnlayout`.
- `gradle.sh <new-work-dir> <repo>`: the same jar, the layer `COPY
  build.gradle settings.gradle ./` then `gradle dependencies` and a task
  that resolves the runtime classpath, each on an empty Gradle home.

01-01 05Z, `main` 585a105, Yarn 4.19.0, Maven 3.9.11, Gradle 8.14.9: the
vendored berry layer fails (YN0001, ENOENT on the tarball) and passes with
`.socket` copied; hosted passes. The vendored Maven layer fails (`Could not
find artifact …:1-socket.<hex8> in socket-patch-vendor`), also with `.mvn`,
and passes with `.socket/vendor`. The vendored Gradle layer fails both
commands (`Could not read script '…/.socket/gradle/socket-patch.settings.gradle'`),
still fails with `.socket/vendor` alone, and passes with `.socket/gradle`
and `.socket/vendor`. A hosted Gradle layer (the bench's fixture, `gradle
help --offline`) fails the same way until `.socket/gradle` is copied.
