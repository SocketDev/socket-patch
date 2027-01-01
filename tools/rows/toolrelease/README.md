# A new release of a package manager beside the one the entries ran

A release no entry and no CI leg names is a lead: run the same rows with
both binaries and `diff` the outputs (replace the version in the first
line with `sed`). List the tool's hunt issues first (`R/issues?labels=pm:<tool>`; a version
in a title is one search word, so `2026.14` misses `2026.14.2`): the uv
hunt had filed #2533 (uv 0.12.22 and later write `revision = 5`) two weeks
before this directory's uv run found it again.

Which release is new: `npm view <pkg> time --json | tail` (bun, pnpm, vlt,
`@yarnpkg/cli-dist`, npm), `https://pypi.org/pypi/<tool>/json` (uv, poetry,
pdm, pipenv), then `grep` the entries for the version.

- **Bun**: `npm i bun@<v>`; the binary is `node_modules/bun/bin/bun.exe`
  (copy it to a `bin/bun`, link `bunx` to it, put that first on `PATH`).
  Rows: `../seqx.sh bun<label> <port> has-flag@4.0.0 supports-color@7.2.0`
  with `MODE=vendored` and `MODE=hosted` (a project under
  `$ROWS_HOME/proj/bun<label>/{proj,orig}` locked by that Bun);
  `../outside/bunrow.sh <port> control|member-tgz` with and without
  `LOCKB=1`; `bunagent.sh <cli> <work> hoisted|isolated` (an agent record
  in a workspace: apply, a clean reinstall, apply, vex, rollback). The
  repository's suites: `e2e_redirect_bun_build`, `e2e_vendor_bun_build`,
  `mode_migration_bun` with `--include-ignored`,
  `SOCKET_PATCH_BUN_E2E_REQUIRED=1` and `SOCKET_PATCH_BUN_E2E_VERSION=<v>`
  (a wrong version fails them, which shows they ran that Bun).
  `e2e_bun_lockb` with `SOCKET_PATCH_BUN_LOCKB_EXTENDED=1` needs
  `api.github.com` for a `github:` dependency: one test fails here under
  any Bun.
- **uv**: `scripts/uv-vex-matrix.sh <v>...` in the repository fetches each
  release from PyPI and replays the hosted and vendored real-uv suites
  (`UV_VEX_MATRIX_BIN_DIR` keeps the binaries, `TMPDIR` holds its log).
- **pnpm**: `npm i pnpm@<v>`, then `../pnpm/mk.sh` and `../pnpm/row.sh`.

On 585a105: Bun 1.5.0 beside 1.4.4, and pnpm 12.30.1 beside 12.29.0, give
the same output in every row. uv 0.13.17 and 0.14.0 fail three hosted
lanes that 0.12.17 passes: #2533.

Other releases by npm: `npm i vlt@<v>`, `@yarnpkg/cli-dist@<v>` (its
`bin/yarn.js`), and an older CLI, `@socketsecurity/socket-patch@<v>`.

`bunpatch.sh <scratch> <bun-version> <hosted|vendored>` (12-21): a Bun
project with an `overrides` entry and a `bun patch` of `ms` (the two
projects are built by hand: `bun install`, `bun patch ms@2.1.2`, an edit,
`bun patch --commit node_modules/ms`); `../hapi.py 8472 <log> has-flag@4.0.0
ms@2.1.2 left-pad@1.3.0`. Bun 1.5.0 and 1.4.4 write the same `package.json`,
`bun.lock` and patch file, and the rows are the same line for line.
Pipenv, Poetry and Bundler: the repository's own suites take the release
(`SOCKET_PATCH_PIPENV_E2E_VERSIONS`, `SOCKET_PATCH_POETRY_BIN` with
`…_POETRY_E2E_VERSION`, a wrapper directory with
`SOCKET_PATCH_BUNDLER_E2E_VERSION`); see `../pipenvpylock/README.md`.

## .NET, Gradle and Bundler past CI's pins (12-23)

Which release is new, beyond npm and PyPI:
`https://rubygems.org/api/v1/versions/bundler.json` (with dates),
`https://services.gradle.org/versions/current`,
`https://repo.packagist.org/p2/composer/composer.json`,
`https://static.rust-lang.org/dist/channel-rust-stable.toml` (CI's Cargo
matrix takes `stable`, so that one is covered), and for .NET
`docker pull mcr.microsoft.com/dotnet/sdk:<major>.0`. `go.dev` is outside
the network.

- **.NET**: `dockerd`, `docker pull mcr.microsoft.com/dotnet/sdk:11.0`,
  `docker create`, `docker cp <id>:/usr/share/dotnet <dir>`; then
  `SOCKET_PATCH_DOTNET=<dir>/dotnet/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1
  SOCKET_PATCH_DOTNET_E2E_VERSION=11 cargo test -p socket-patch-cli --test
  e2e_nuget_dotnet_build -- --ignored` (nuget.org is inside the network; the
  four flows take 9 s). An agent row needs no API: restore a `net11.0`
  project with `NUGET_PACKAGES=<store>`, `../stage.py . <uuid>=pkg:nuget/
  Newtonsoft.Json@13.0.3=LICENSE.md=<store>/newtonsoft.json/13.0.3/
  LICENSE.md=<suffix>`, then `apply --offline --json`, `vex --offline
  --product <purl>`, `rollback --offline --json`.
- **Gradle**: `curl -L https://services.gradle.org/distributions/
  gradle-<v>-bin.zip` (it redirects to Gradle's distribution releases on
  GitHub; the `.sha256` beside it is on a host outside the network, so the
  check here is `gradle --version` against the `buildTime` of
  `versions/current`). Then `SOCKET_PATCH_GRADLE_E2E_GRADLE=<dir>/bin/gradle
  SOCKET_PATCH_GRADLE_E2E_VERSION=<v> SOCKET_PATCH_GRADLE_E2E_REQUIRED=1`
  and each test binary with `--include-ignored`, from the CLI crate's
  directory with `CARGO_MANIFEST_DIR=$PWD`. The probe reports
  (`…_PROBE_DIR`) carry the release in their file names. Times on four
  cores: `e2e_gradle_agent_build` 135 s, `e2e_gradle_discovery_build` 7 s,
  `e2e_redirect_gradle_build` 19 minutes, `e2e_vendor_gradle_build` 285 s,
  the three `gradle_multi_project` tests of `e2e_vendor_jvm_build` 91 s.
- **Bundler**: `gem install bundler -v <v>`, a wrapper directory whose
  `bundle` is `exec <ruby's bin>/bundle _<v>_ "$@"`, first on `PATH`.
  `diff -ru` of two unpacked `.gem` files (`tar -xf`, then `data.tar.gz`)
  is the changelog: the gem ships none.
- **Bundler's cooldown** (4.1: `BUNDLE_COOLDOWN`, `--cooldown`, a
  `cooldown:` on a `source`, `:cooldown:` in gemrc): a release younger
  than N days is no candidate, by the `created_at:` of its compact-index
  line; a release the lock holds is exempt. rubygems.org serves that field
  now (`curl https://rubygems.org/info/rack | tail -1`).
  `gem-cooldown-hook.patch` (`git apply`, never pushed) gives the stand-in
  indexes of `e2e_redirect_gem_build` a publish time: `ROW_CREATED_AT=<time>`
  for the upstream index, `ROW_CREATED_AT_PATCH=<time>` for the patch
  registry's, and `ROW_COOLDOWN=<days>` sets `BUNDLE_COOLDOWN` for every
  `bundle` the suite starts. The control: both times now and 30 days, and
  the fixture's own first install stops on "1 version excluded by the
  cooldown setting".

On 585a105: .NET SDK 11.0.101 passes the four flows and the agent row (its
`project.assets.json` is version 4; `packageFolders` and `libraries` keep
their shape). Bundler 4.1.3 gives what 4.1.2 gives: 34 vendored tests
pass, 58 hosted pass and the same five oracles fail at the same lines.
With an upstream release dated 2020, the patch registry's dated now and a
30-day cooldown, the hosted suite gives the same 58 and 5. Gradle 9.9.4
passes its five suites (154 tests).

## Python 3.15 and Ruby 4.0 past CI's pins (12-23 05Z)

CI's Python is 3.12.10 and its Ruby legs end at 3.4.

- **Python 3.15**: the interpreter as above (`../freethreaded/README.md`).
  The agent rows: `PYV=3.15 ../freethreaded/rows.sh`. The real-uv suites
  take it by `SOCKET_PATCH_UV_E2E_PYTHON=<python3.15>` with
  `SOCKET_PATCH_UV_E2E_BIN=<uv 0.12.17> …_VERSION=0.12.17 …_REQUIRED=1`
  (0.13 and later fail three hosted lanes: #2533), and a `python3` link to
  it first on `PATH` for the pip tests: `cargo test -p socket-patch-cli
  --all-features --test e2e_vendor_pypi_build -- --include-ignored` and
  `--test e2e_redirect_uv_build -- hosted_ --ignored`. A shim in place of
  the uv binary that logs `$UV_PYTHON` shows which interpreter a flow ran.
- **Ruby 4.0**: `dockerd`, `docker pull ruby:4.0` (Ruby 4.0.10, RubyGems
  and Bundler 4.0.20, Debian 13; it has git, gcc and python3). A test
  binary built here runs inside it: `REPO=<checkout> rubyimage.sh
  <checkout>/target/debug/deps/e2e_vendor_gem_build-<hash>
  --include-ignored` (the same for `e2e_redirect_gem_build`).
  `gemagent.sh <cli> <stage.py> path|system|image` is an agent row inside
  the image (mount the directory that holds the three read-only and hand
  the proxy variables through, as `rubyimage.sh` does).

On 585a105: Python 3.15.3 passes the 16 agent rows, the 43 tests of the
vendored suite and the 9 hosted uv flows. Ruby 4.0.10 with Bundler 4.0.20
passes the vendored suite (34) and the hosted suite (63, the five oracles
of Bundler 4.1 included), and the three agent rows apply, attest and undo.

## Pipenv 2026.20.1, Cargo 1.101.0, Bundler 4.1.4 and Go 1.28rc1 (12-30 09Z)

More places to ask which release is new: `rustup check` (the `stable`
toolchain on the host against the channel), the Go module proxy
(`https://proxy.golang.org/golang.org/toolchain/@v/list`, with the release
candidates; `…/@v/v0.0.1-go<v>.linux-amd64.info` has the date),
`https://mcr.microsoft.com/v2/dotnet/sdk/tags/list`, and
`https://services.gradle.org/versions/all` (the 8.x line beside 9.x, and
milestones). One loop over the npm and PyPI names takes ten seconds: do
it at the start of a run that has no lead.

- **Pipenv**: `MODE=hosted|vendored PV=<v> pipenv_row.sh <work> <cli>
  <port>` is `../pipenvpylock/hostedrow.sh` with no `rm -rf` (each row a
  new directory) and a mode; `pipenv_pylockrow.sh` is the same for a
  `use_pylock = true` project; `PV=<v> pipenv_remedyrow.sh` runs the two
  reinstall remedies the warnings print, after the scan and after the
  undo. All three want `../pypi/pyapi.py <port> <log> <six wheel> six
  1.16.0 six.py` running. `diff` two releases' outputs after replacing
  the version.
- **Cargo**: `rustup toolchain install <v> --profile minimal` beside the
  host's. `cargo_suites.sh <repo> <out> <v>` runs CI's five real-cargo
  suites from built test binaries under that release with its own lock
  version (the suites assert the release). `cargo_agentrow.sh <work>
  <cli> <tools/rows> <toolchain>` is an agent record over real `hex`
  through both profiles, with no remedy run, and the undo.
- **Bundler**: `gem install bundler -v <v> --install-dir <d>/<v>` and the
  wrapper `tests/common/bundler_e2e.rs` describes;
  `bundler_suites.sh <repo> <out> <wrapper-dir> <v>` runs both real-Bundler
  suites with `--include-ignored` and writes each failed set to a file.
- **Go**: `GOTOOLCHAIN=go<v> go version` downloads a release (a candidate
  too) into `$GOMODCACHE/golang.org/toolchain@v0.0.1-go<v>.linux-amd64/`;
  `go_suites.sh <repo> <out> <that bin> <v>` runs the five real-go suites
  with `GOTOOLCHAIN=local`. `../gotools/row.sh` (copy `mk.sh` without its
  `rm -rf`) with that `go` first on `PATH` is the global-mode row.

On 585a105: Pipenv 2026.20.1 beside 2026.14.4 writes the same
`Pipfile.lock` and `pylock.toml` (the date aside) and gives the same rows
in both modes, with and without `use_pylock`; both printed remedies do
what they say. Cargo 1.101.0 beside 1.100.1: the same lock, `cargo vendor`
tree, registry and build-directory layout and fingerprint fields; the
agent row is the same line for line; the five suites pass (74 tests).
Bundler 4.1.4 beside 4.1.3: 34 vendored pass, 58 hosted pass and the same
five oracles fail at the same lines. Go 1.28rc1 beside 1.27.5: the five
suites pass (79 tests each) and the global-mode row is the same.

`rel.py <ISO time>` lists what npm, PyPI and RubyGems published since that
time for the tools in its three lists (01-01 05Z: 13, 20 and 4 names).
