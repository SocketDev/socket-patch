# What a scan leaves in what the project publishes

A scan's project builds and installs; these rows ask about the artifact
the project hands to others (#2547, #2555, #3062; entry 12-23 11Z).

- `pubrow.sh <cli> <port> <work-dir> <npm|pnpm|yarn1|bun|berry> [hosted|vendored]`:
  a package that is not private (`@acme/lib`, `files: ["index.js"]`) with
  `left-pad@1.3.0` locked by the real tool; the scan; `npm pack`; the
  `package.json` inside the tarball and whether it holds the patch URL and
  its access token. Needs `../hapi.py <port> <log> left-pad@1.3.0`
  (`HAPI_BERRY=<yarn.js>` and `BERRY_JS=<yarn.js>` for berry; do not export
  a `YARN_*` name for it, berry reads those as settings). `PNPM=<binary>`
  runs another pnpm. For the rows without a `files` list, delete the key
  in the scanned project and pack again.
- `goinstall.sh <work-dir> <cli> [none|agent|vendored|hosted-line ...]`: a
  Go command module behind `../gotools/mk.sh`'s file proxy. The mode's
  command in a fresh checkout, `go run .` there, the tree published as the
  next version (a nested module directory left out, as in a tag's zip),
  then a user's `go install example.com/tool@<version>` and
  `go run example.com/tool@<version>` from an empty directory. `vendored`
  goes through the suites' stand-in vendoring service: `REPO=<repository>`
  and `DRIVER=<the scratch_drive test binary>` (the driver's source is in
  entry 12-12 19Z; never commit it). `hosted-line` writes the hosted
  `replace` by hand; for the product's own line, run a hosted scan on the
  bench's project (`socket-patch-bench serve golang/hosted`, `../bench/sp.sh`),
  publish its `go.mod`, `go.sum` and `main.go` to a file proxy as
  `example.com/bench/app@v1.0.0` and install that.

12-23 on 585a105. npm family: with a `files` list only hosted Yarn berry
ships the token (`resolutions` in `package.json`); without one, hosted
pnpm 12 does too (`pnpm-workspace.yaml`), and npm packs a Bun project's
`bun.lock`. Vendored berry and pnpm 10 ship a `file:` entry, no token.
Go 1.27.5: agent, vendored and hosted all leave a `replace`, and
`go install <module>@<version>` then exits 1 ("contains one or more
replace directives"); the control installs.

## Gradle and Maven (#3063, #2555; entry 12-23 13Z)

- `gradle_hosted.rs`: two scratch tests for the end of
  `crates/socket-patch-cli/tests/e2e_redirect_gradle_build.rs` (never
  commit them). `gradle_hosted_scratch_publish` applies `maven-publish` to
  the suite's single project under four publications (no `versionMapping`,
  `allVariants { fromResolutionResult() }`, the Maven Publish guide's
  block, locking alone) and prints the dependency's version in the
  generated pom and `module.json` before and after a hosted scan.
  `gradle_hosted_scratch_consumer` publishes the library to a file
  repository and resolves it from a second project.
- `gradle_vendored.rs`: the same publication after `vendor`, for the end
  of `e2e_vendor_gradle_build.rs`.
- Run each with `cargo test -p socket-patch-cli --test <suite> --
  --ignored --exact <name> --nocapture` (real Gradle on `PATH`; a test
  build 2 to 4 minutes, the hosted rows 134 s, the consumer 52 s, the
  vendored row 32 s).
- `central/`: a one-module library with `central-publishing-maven-plugin`
  and no `<distributionManagement>`. `python3 stub.py 8499 <log> &`, a
  settings file with a `central` server entry (any user and password: the
  plugin's `centralBaseUrl` is the stub), a `src/main/java` class, then
  `mvn -B -s <settings> -Dmaven.repo.local=<dir> deploy`. The stub answers
  500, so the build ends in "Unable to upload bundle" after the bundle is
  made; read `target/central-publishing/central-bundle.zip`. The control
  is the pom without its `<build>`.

12-23 on 585a105, Gradle 8.14.3: hosted mode with either `versionMapping`
block publishes `1.10.0-socket.4d5e6f70` in the pom and the module file,
and the consumer fails ("Could not find"); without the block, and in
vendored mode, the publication keeps `1.10.0`. Maven 3.9.11, plugin
0.9.0: `deploy` stages `pom.xml` as it stands and uploads it; the control
exits 1 for the missing `<distributionManagement>`.

## sbt (#3064; entry 12-23 15Z)

sbt runs here: the launcher from its release archive
(`github.com/sbt/sbt/releases/download/v1.13.0/sbt-1.13.0.tgz`), Java 21,
and Maven Central through the proxy.

- `sbt/sbtwrap.sh`: what `SOCKET_PATCH_SBT_E2E_SBT` names. The suites
  scrub `JAVA_TOOL_OPTIONS`, which carries the proxy and the trust store
  here; the wrapper passes both to the launcher as `-D` flags.
- `sbt/seed.sh <seed-dir> <sbtwrap.sh> sbtVersion update`: one boot of
  sbt into a seed for `SOCKET_PATCH_SBT_E2E_SEED`. Without a seed every
  test boots sbt from Central, and Central answered 429 to the second
  cold boot; the seed took four attempts with a pause between them.
- `sbt_vendored.rs`: `sbt_vendor_scratch_publish` for the end of
  `e2e_sbt_vendor_build.rs` (never commit it). It sets `organization`,
  `name` and `version`, then runs `makePom`, `publishM2` and
  `publishLocal` before and after `vendor`, and resolves the published
  library from a second build with the library's checkout moved away and
  ivy-local emptied (ivy-local precedes `mavenLocal`, and its `ivy.xml`
  keeps the declared version). `SCRATCH_VARIANT=transitive` patches
  `commons-lang3`; `remedy` adds a `pomPostProcess` to `build.sbt` and
  runs the rows again; `rollback` prints the undo's warnings and the next
  build's classpath (#3045).
- `sbt_hosted.rs`: `sbt_hosted_scratch_publish` for the end of
  `e2e_sbt_build.rs`: `a/makePom`, `root/makePom`, `a/publishM2`,
  `a/publishLocal` before and after `get --mode hosted`, then a consumer
  in a second workspace. The publication rows clear `target/`, which holds
  the evidence the hosted gate reads: run `sbt update` again before the
  pin. `SCRATCH_VARIANT=rollback` as above.
- Run each with `SOCKET_PATCH_SBT_E2E_SBT=<sbtwrap.sh>
  SOCKET_PATCH_SBT_E2E_SEED=<seed-dir> cargo test -p socket-patch-cli
  --test <suite> -- --ignored --exact <name> --nocapture` (a test build 1
  to 3 minutes, each row 40 to 75 s).

12-23 on 585a105, sbt 1.13.0: in both modes `makePom` and `publishM2`
write `<base>-socket.<hex8>` for a library the project declares, and the
consumer fails ("Error downloading … Not found"); a library reached
through another one is not in the pom; `publishLocal`'s `ivy.xml` keeps
the declared version; no pom has `<repositories>`. With the
`pomPostProcess` of #3064 the pom names the upstream version, the
consumer resolves, the library still builds on the patched jar and
`vendor --check` exits 0.

## What a library's own package packs (#3066, #2547; entry 12-23 17Z)

#2673 gave a vendored or agent run a next step for a gemspec that lists
its files with `git ls-files` (#2354). These rows ask the same of the
other packers, and what a hosted pin leaves in the packed files.

- `gembuild.sh <work-dir> <cli> <url> <hosted|vendored> <old|new>`: the
  gem `mono` (`gemspec` in its `Gemfile`, a committed lock) with the
  `files` list of a `bundle gem` template: `old` (Bundler 1.x to 2.1,
  which keeps `Gemfile`) or `new` (2.2+, which rejects it). `gem build`
  before and after the scan: the gem's files, its metadata dependency,
  the files that name the patch URL, and `gem install` of the built gem
  into an empty home. Needs `../wrapgem/svc.rb … rack 3.2.9 …` at `<url>`.
- `uvsdist.sh <work-dir> <cli> <port> <vendored|hosted> [backend]`: a uv
  library on hatchling, setuptools, `scm` (setuptools with
  setuptools-scm), `uv_build`, poetry-core, pdm-backend or flit_core.
  `uv build` before and after the scan: the sdist's files and its
  `pyproject.toml`, the wheel's `Requires-Dist`, then the sdist installed
  by name from a `--find-links` directory by uv and by pip. Needs
  `../pypi/pyapi.py <port> <log> <six-1.16.0 wheel> six 1.16.0 six.py`.
- npm: `pubrow.sh … npm|pnpm vendored`, then delete `files` from the
  scanned `package.json` and `npm pack` (`pnpm pack`) again. The agent
  form: `../stage.py` a record for `node_modules/left-pad/index.js`,
  `apply --offline`, `npm pack`.

12-23 on 585a105. Vendored: `npm pack` and `pnpm pack` without a `files`
list pack `.socket/vendor/` (231 bytes became 5,209), and so do a
hatchling 1.33.0 and a setuptools-scm 10.3.4 sdist (5 files became 10);
plain setuptools, `uv_build`, poetry-core, pdm-backend and flit_core do
not; the gem run names its gemspec. Remedies that were run: `.socket/`
in `.npmignore`, `"files": ["*", "!.socket/"]`, `[tool.hatch.build.
targets.sdist] exclude = [".socket/"]`, `prune .socket` in `MANIFEST.in`.
Hosted: every uv sdist carries `[tool.uv.sources] … url` with the access
token in `pyproject.toml`; a gem on the `old` template carries it in
`Gemfile` and `Gemfile.lock`. No consumer install breaks in any row.

## Yarn 1 and a `files` list (#3067; entry 12-23 19Z)

- `yarn1files.sh <cli> <hapi-port> <work-dir> [pub-port]`: `@acme/lib`
  with `files: ["index.js"]`, locked by Yarn 1. `yarn pack` before and
  after `scan --mode vendored`; again with the uuid directory's
  `.gitignore` moved away (the cause); `yarn publish` to `pubstub.py`;
  a root `.npmignore` and a root `.yarnignore` that name `.socket/`; an
  `.npmignore` of `*` beside the `.gitignore`, and `vendor --check` over
  it. Needs `../hapi.py <hapi-port> <log> left-pad@1.3.0`.
- `pubstub.py <port> <out-dir>`: a registry that only takes a publish and
  writes each attachment to `<out-dir>`. Start it with an out-dir outside
  the row's work directory (the row uses `<work-dir>/pubout`).
- The other packers: `pubrow.sh … npm|pnpm|bun|berry vendored`, then in
  the scanned project `npm pack`, `pnpm pack`, `bun pm pack
  --destination <dir>` and berry's `yarn pack --out <file>`, with the
  `files` list and without it. For the two-file row, write `*` into
  `<uuid>/.npmignore` and `.socket/vendor/.npmignore` first.

12-23 on 585a105, Yarn 1.22.22: with a `files` list `yarn pack` goes
from 2 files to 6 (the tarball, its sidecar, `.gitattributes`,
`.gitignore`) and `yarn publish` uploads the 6; without the uuid
`.gitignore` it packs 2; a root `.npmignore` or `.yarnignore` changes
nothing; an `.npmignore` or `.yarnignore` in the uuid directory gives 2,
and `vendor --check`, a rescan and `vendor --revert` accept it. npm
10.9.9, pnpm 10.28.0, Bun 1.4.5 and Yarn 4.19.0 honour the list. With no
list all five pack the directory (Yarn 4 leaves its `.gitignore` out),
and with the two `.npmignore` files all five pack the package's 2 files.

## What `cargo package` packs (a comment on #3066; entry 12-23 21Z)

- `cargopkg.sh <new-work-dir> <cli> [bin|lib]` with `REPO=<repository>`
  and `DRIVER=<the scratch_drive test binary>` (entry 12-12 19Z): a crate
  with `hex = "0.4"` locked at 0.4.2 while crates.io has 0.4.3, in a
  `CARGO_HOME` of its own. Before and after a vendored run through the
  suites' stand-in service: `cargo package --list`, the `hex` entry of the
  packaged `Cargo.lock`, `[patch]` in the packaged manifest, a build of
  the unpacked `.crate`, `cargo package --locked`. It never runs
  `cargo publish` and deletes nothing: auto mode refused the first form
  of the row, which did both.

12-23 on 585a105, cargo 1.97.0: the list goes from 6 files to 8
(`socket-patch.vendor.json` and `state.json`; the vendored crate's
directory is left out, and the row's hand-staged record adds 3 more);
the packaged manifest has no `[patch]`; the packaged lock names
`hex 0.4.3` where the control names 0.4.2, and cargo says so only under
`-v`; `cargo package --locked` exits 0 and compiles 0.4.3.
