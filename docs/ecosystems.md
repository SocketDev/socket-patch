# Ecosystem & platform support

This is the detailed support matrix for `socket-patch`: which package ecosystems work
with which [patch mode](../README.md#patch-modes), the per-ecosystem caveats, and
the platforms the binary ships for.

For what the three modes *are* and how to choose between them, see
[Patch modes](../README.md#patch-modes) in the README.

## Mode × ecosystem matrix

The backticked slug in each row is the value `-e`/`--ecosystems` accepts (e.g.
`--ecosystems npm,pypi,golang`).

For a project that Bazel builds, see
[Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported): the table
below is about what a package manager installs and builds.

| Ecosystem | agent (`--mode agent`) | vendored (`--mode vendored`) | hosted (`--mode hosted`) |
|-----------|------------------------|------------------------------|--------------------------|
| npm (`npm`) — pnpm / yarn / berry / bun / vlt | ✅ project-local `node_modules` installs, vlt's `node_modules/.vlt` store included (every store copy, copy-on-write); Yarn Plug'n'Play is not supported in any mode (`yarn_pnp_unsupported`, see yarn berry in the [npm hosted-mode notes](#npm-hosted-mode-notes)) | ✅ seven lockfile flavors: package-lock, yarn classic, yarn berry (node-modules linker; PnP refused), pnpm v9/v13, pnpm legacy v5.4/v6.0 (`pnpm 7/8` — frozen installs are path-bound because those majors absolutize `file:` override specifiers; moved checkouts run one `pnpm install --offline --no-frozen-lockfile`, surfaced as `vendor_pnpm_legacy_absolute_specifier`), bun text `bun.lock` lockfileVersion 0/1/2/3 and native binary `bun.lockb` revisions 1/2/3 (binary locks stay binary; text workspace vendoring requires lockfileVersion 2 — see [Bun compatibility](testing/bun-compatibility.md)), vlt `vlt-lock.json` lockfileVersion 0/1 (patched package directories for direct dependencies of the root or a workspace member; transitive targets refused — see [vlt notes](#npm-vlt-notes)). Rush monorepos using lockfileVersion 9.0 are wired through `pnpm-config.json` and each directly-depending project's `package.json` — see [Rush notes](#npm-rush-monorepos) | ✅ package-lock / npm-shrinkwrap, pnpm-lock.yaml and legacy shrinkwrap.yaml (pnpm 1–12 and 13.0.0-alpha.0, including JSON projects), yarn classic, yarn berry, bun, vlt (`vlt-lock.json` without `lockfileVersion`, 0 or 1) — pnpm, berry, bun and vlt carry constraints, see [npm hosted-mode notes](#npm-hosted-mode-notes) and [vlt notes](#npm-vlt-notes) |
| PyPI (`pypi`) — uv / poetry / pdm / pipenv / pip / [pnpm](#cargo-and-python-in-a-pnpm-workspace) | ✅ in place + `.dist-info/RECORD` rows rewritten (see [PyPI: `RECORD` after an agent-mode patch](#pypi-record-after-an-agent-mode-patch)) | ✅ uv project/script locks, PEP 751 `pylock.toml` / `pylock.<name>.toml` (except pnpm), poetry, pdm (the `lock_version`s hosted mode accepts; the `4.6.0` lock of PDM 2.29.8 and later is refused), pipenv (Pipenv 2018 or later — every `Pipfile.lock` category is rewired, lock-only checkouts included; Pipenv 2023+ does not hash-check local wheels — `vendor_integrity_unverified`; Pipenv 2023.7.9+ exports the vendored wheel without a hash, so `pipenv requirements --hash` output fails pip's hash-checking mode — `pypi_pipenv_hash_export_unsupported`; a venv still holding the upstream release is reported as `pypi_pipenv_stale_install`; see [Pipenv compatibility](testing/pipenv-compatibility.md)), and requirements.txt. Native uv vendoring requires uv ≥ 0.2.35 (the `[[package]]` lock grammar); hosted mode covers native `uv.lock` from uv 0.1.45 (the first release whose `uv lock` writes one) and requirements from uv 0.0.5; see [uv compatibility](testing/uv-compatibility.md). Declined where a rules_python hub of a Bazel workspace reads the file, see [Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode) | ✅ requirements.txt including hash continuations, uv project/script locks, and PEP 751 locks. An environment that already holds the upstream release is left as it is and reported as `redirect_pypi_stale_install` (the same run's `--vex` leaves the package out): install into a fresh virtualenv, or uninstall the package before installing again. Version/source ambiguity is refused; see [uv compatibility](testing/uv-compatibility.md). Poetry 1.x and 2.x locks are supported; Poetry 0.x ignores URL sources and is refused. See [Poetry compatibility](testing/poetry-compatibility.md). Pipenv `Pipfile.lock` (pipfile-spec 6 — Pipenv 7 and later; `path` references for 7–11, `file` from 2018; lock-only checkouts and Pipenv's out-of-tree venv are discovered; a warm venv that Pipenv will not reinstall over warns `redirect_pypi_stale_install`; see [Pipenv compatibility](testing/pipenv-compatibility.md)). `pdm.lock` is supported for the lock formats PDM 0.12–1.4 and 2.8.1–2.29.7 write (`lock_version` 2 / 4.3–4.5.1); the identity-losing 3.1 / 4.0–4.2 formats (PDM 1.8–2.7) are refused, and so is the `4.6.0` format PDM 2.29.8 and later write (`redirect_pdm_refused`; vendored mode refuses it with `pypi_pdm_lock_version_unsupported`), which is why both modes are Experimental for PDM, see [v5 support tiers](#v5-support-tiers). PDM 2.8.0 writes an indistinguishable `4.3` lock but shares that identity-loss bug, so a rewritten 2.8.0 lock crashes `pdm sync` — upgrade to ≥ 2.8.1. See [PDM compatibility](testing/pdm-compatibility.md). |
| pixi (`pypi`) — the Python packages of a pixi project, from conda channels or PyPI | ✅ in place, in every environment under `.pixi/envs`: PyPI wheels and pure-Python conda packages (compiled conda packages are not supported yet and are skipped) — see [PyPI: pixi projects](#pypi-pixi-projects) | ❌ refused (`pypi_no_requirements` / `pypi_pyproject_only`, which name agent mode) | ❌ nothing rewritten (`redirect_pypi_pixi_project` names agent mode) |
| Cargo (`cargo`) | ✅ [project-local copies for pnpm](#cargo-and-python-in-a-pnpm-workspace), otherwise in-place + `.cargo-checksum.json` rewrite (shared registry-cache caveat — see [Cargo: shared registry cache](#cargo-shared-registry-cache)) | ✅ `[patch.crates-io]` path entry in the root `Cargo.toml` (v5; per-version Socket keys; pre-v5 `.cargo/config*` wiring migrates on re-run); a crate not vendored yet needs a `Cargo.lock` (`cargo_no_lockfile`) | ✅ except pnpm, per-patch sparse registry (`[registries.socket-patch-<uuid>]` + Cargo.lock source/checksum); needs cargo 1.68+ (sparse registries) — a project whose `rust-version` or `rust-toolchain[.toml]` declares an older cargo is refused (`redirect_cargo_old_cargo`), use `--mode vendored`; direct dependencies only — a crate another dependency also pulls in is refused, use `--mode vendored`; a crate the user overrides with `[patch]` (path, git or another registry) is refused too, the override is left alone; a `cargo vendor` or `cargo local-registry` project (crates.io replaced by an on-disk source in the project's, a parent directory's or `$CARGO_HOME`'s `.cargo/config*`) is refused, use agent mode; with no `Cargo.lock` nothing is redirected (`redirect_cargo_no_lockfile`, `cargo_no_lockfile`): run `cargo generate-lockfile` first, see [Cargo: shared registry cache](#cargo-shared-registry-cache); in a Bazel workspace a crate is not pinned while a rules_rust hub reads the project's Cargo files without its cargo config (`redirect_cargo_bazel_config_unread`), see [Bazel workspaces: Cargo](#bazel-workspaces-cargo); a package other projects consume is pinned like any other, and the pin breaks them: `cargo publish` rejects a dependency sourced from another registry, and a project that takes the package as a git dependency (or a path dependency from outside this project's cargo config) cannot load the package's manifest, because the registry is defined only in this project's `.cargo/config.toml`. Use `--mode vendored` for such a package: it patches this project's own builds only, since cargo ignores the `[patch]` table of a published or depended-on package, so its users resolve the upstream crate and patch it in their own project |
| RubyGems (`gem`) | ✅ in place | ✅ Gemfile + Gemfile.lock path pair (a CRLF `Gemfile.lock`, as a `core.autocrlf` checkout leaves it, is edited and reverted in its own line ending, and a lock mixing CRLF and LF fails closed; a gem locked as precompiled platform gems is vendored from the patched platform gems of its fix, one patch per platform, when that fix has a patch for every platform the lock names, and is skipped with `vendor_prebuilt_platform_pending` otherwise, see [Ruby gems: native extensions](#ruby-gems-native-extensions); `Gemfile` spelling only — a `gems.rb` twin, which bundler ≥ 2 loads instead, or a `BUNDLE_GEMFILE`-configured manifest makes vendoring refuse with `gemfile_not_loaded` before any write); declined where a rules_ruby hub of a Bazel workspace reads the pair, see [Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode) | ✅ a `source:` option on the gem's own declaration, the lock converged to match (see [Ruby gems: hosted mode](#ruby-gems-hosted-mode)) — edits `gems.rb` + `gems.locked` or `Gemfile` + `Gemfile.lock`, whichever the project holds (a `Gemfile` + `gems.rb` twin is refused with `redirect_gem_twin_manifest_ambiguous`: bundler 1.x loads the `Gemfile`, bundler ≥ 2 loads `gems.rb`, and nothing in the project says which bundler installs it; bundler 4's `BUNDLE_LOCKFILE` (environment, app config or global config) naming any other lock is refused with `redirect_gem_bundle_lockfile_unsupported`, as is vendoring with `gemfile_not_loaded`; spellings that diverge beyond Socket's own edits fail closed with `redirect_gem_gemfile_spellings_diverge`; `BUNDLE_GEMFILE` from `.bundle/config` (which outranks the environment, as in bundler), the environment, or the global `~/.bundle/config` / `$BUNDLE_USER_CONFIG` (lowest, as in bundler) is followed when it names the project's `Gemfile` / `gems.rb`, and any other configured manifest is refused with `redirect_gem_bundle_gemfile_unsupported`); a Bundler all-source, exact-source or hostname mirror in app config or the scan environment can capture the patch registry, so the redirect is refused with `redirect_gem_mirror_overrides_source` without printing mirror URLs (scope mirrors to `mirror.https://rubygems.org`; user-global config and mirrors set only in a later install environment are not inspected); the `CHECKSUMS` pin needs bundler ≥ 2.6 (an older lock is still pinned by source and installs frozen; the run says once, with `redirect_gem_no_checksums_section`, that it cannot record the checksums); a stale pre-redirect materialization that `bundle install` would reuse instead of refetching is replaced with the verified patched gem when it is the project's own, else flagged `redirect_gem_stale_install` with the remedy (see "Ruby gems: gems already installed" below and CLI_CONTRACT.md's "Gem stale-install guard"). In a Bazel workspace whose rules_ruby call holds the gem to another sha256 in `gem_checksums`, or has a `gem_checksums` that is not written out in the call, nothing is written for it (`redirect_bazel_gem_checksums_pinned`); see [Bazel workspaces: RubyGems](#bazel-workspaces-rubygems) |
| Go (`golang`) | ✅ `go.mod` `replace` → `.socket/go-patches/` — see [Go: directory replaces and go.sum](#go-directory-replaces-and-gosum) | ✅ `replace` → the committed vendor tree | ✅ (free tier) fork-style `replace` → `patch.socket.dev/gopatch/<uuid>` + committed `go.sum` pin; see [Go notes](#go-directory-replaces-and-gosum). Paid hosted patches are unsupported; `redirect_golang_unsupported` names the vendored remedy |
| Maven (`maven`) — Maven and Gradle | ✅ in place in every copy the build consumes: each `~/.m2` copy it reads and each Gradle `files-2.1` copy; `~/.m2` `.sha1`/`.md5` sidecars are rewritten, Gradle copies get advisories; jar-member records swap in the patch service's whole jar — prefer vendored / hosted, see [Maven & NuGet caveats](#maven--nuget-caveats) and [Gradle](#gradle) | ✅ suffixed Maven repository (`<version>-socket.<hex8>` pin + `.mvn/maven.config` + fallback file repository) for every pom root, single-module or reactor, or Gradle 6.8+ same-GAV repository with settings wiring and SHA-256 checks (a root with both `pom.xml` and a Gradle build wires both); see [JVM vendoring](design/maven-vendoring.md) and [Gradle](#gradle) | ✅ fail-closed by a Socket-only `<version>-socket.<hex8>` suffix: pom projects get a pinned `<version>` (`${property}` versions are refused); Gradle 6.8+ builds get an owned settings script, lock-entry rewrites and a resolution tripwire — see [Maven & NuGet caveats](#maven--nuget-caveats) and [Gradle](#gradle) |
| sbt / Mill / scala-cli (`maven`) | ✅ Coursier caches (sbt 1.3+, sbt 2, Mill, scala-cli) and Ivy caches (sbt 0.13–1.2, `useCoursier := false`) patched in place, Coursier checksum sidecars resynced — see [Scala build tools](#scala-build-tools-sbt-mill-scala-cli) | ✅ sbt 0.13.18+: generated `socket-patch-vendor.sbt` over the committed suffixed `.socket/vendor/maven2` tree; scala-cli directory builds: owned `socket-patch.scala` + same-GAV `.socket/vendor/coursier` tree (Linux / macOS); Mill: not wired (agent or hosted guidance) | ✅ sbt 0.13.18+: one generated `socket-patch.sbt`, gated on sbt's own `sbt update` records; Mill / scala-cli: paste-able snippets only (`redirect_mill_manual_snippet`, `redirect_scala_cli_manual_snippet`) |
| NuGet (`nuget`) | ✅ in-place patching deletes `.nupkg.metadata` and advises on the `.nupkg.sha512` tamper-evidence sidecar; it warns about build output that still holds the previous file and notes assembly signatures the patch invalidated — prefer vendored / hosted, see [Maven & NuGet caveats](#maven--nuget-caveats) | ✅ committed folder feed (its `.gitignore` re-includes the nupkg against `*.nupkg` rules) + `packageSourceMapping` + `packages.lock.json` contentHash pin. In a Bazel workspace whose rules_csharp `nuget.from_lock` reads the project's lock, also a block in the root `MODULE.bazel`, or the package is declined (`vendor_nuget_bazel_workspace`); see [Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub) | ✅ `nuget.config` source + source-mapping, `packages.lock.json` contentHash rewrite. See the locked-mode note in [Maven & NuGet caveats](#maven--nuget-caveats). In a Bazel workspace whose rules_csharp `nuget.from_lock` hub would not take the pin (it reads the lock and not that `nuget.config`, or has the package from a lock the run does not re-pin), nothing is written (`redirect_bazel_nuget_config_undeclared`, `redirect_bazel_nuget_lock_not_repinned`); see [Bazel workspaces: NuGet](#bazel-workspaces-nuget) |
| Composer (`composer`) | ✅ in place (`vendor/`) | ✅ `composer.lock` `dist: path` rewrite; declined in a Bazel workspace, see [Bazel workspaces: Composer](#bazel-workspaces-composer) | ✅ `composer.lock` dist url + shasum rewrite; the entry's `source` and `dist.mirrors` are removed. See [composer-compatibility.md](testing/composer-compatibility.md) |
| Deno (`deno`) | ✅ in place (the only mode for Deno) | ❌ refused (`vendor_unsupported_ecosystem`) | ❌ not supported |

> **Maven / NuGet sidecar caveat**: Maven and NuGet are fully enabled in every mode.
> In-place (agent-mode) patching writes into shared caches: NuGet's post-apply fixup
> deletes `.nupkg.metadata` and raises an advisory for the signed-package
> `.nupkg.sha512` tamper marker it cannot honestly rewrite. A `~/.m2` copy's
> `.jar.sha1`/`.jar.md5` that described the pre-patch bytes are rewritten to the patched
> bytes (and back on rollback); one that already disagreed is left alone. A Gradle
> `files-2.1` copy has no checksum file (its directory names the download's sha1), so
> each patched copy gets advisories instead: `gradle_refresh_reverts`,
> `gradle_daemon_stale` and `gradle_global_cache_shared` (see [Gradle](#gradle)). The
> copy-out modes — `vendor`, `scan --mode vendored`, `scan --mode hosted` — never write
> into the caches and avoid the issue entirely.

## v5 support tiers

The matrix above lists what each mode handles. This table says how much that support
is worth for v5.x. v5 removes no format or mode: everything in the matrix works in v5.0
and keeps working through v5.x. The Experimental tier is the exception: what it covers is
new in v5.x, or was moved down to it (see the PDM note under the table), and can change.

| Tier | Meaning |
|---|---|
| **Supported** | The default. Covered by CI. A regression is a release blocker. |
| **Beta** | Works for the build shapes documented on this page and is tested in CI. Some shapes outside them are refused, and the open issues for that ecosystem describe shapes that are patched incompletely. Preview with `--dry-run` and confirm with a real build before you commit the result. |
| **Legacy** | A format that the package manager itself has retired. socket-patch keeps reading and writing it in v5 and still fixes its bugs, but adds no new features for it. Prefer the upgrade path in the table below. |
| **Experimental** | New, or moved down from a higher tier, and tested in CI only on the build shapes its section lists. What a command does, what it writes and how it words a refusal can change in any v5.x release, and a regression is not a release blocker. Preview with `--dry-run` and confirm with a real build before you commit the result. |
| **Not supported** | Refused with an error code that names the remedy. |

| Ecosystem / format | agent | vendored | hosted |
|---|---|---|---|
| npm: package-lock / npm-shrinkwrap, yarn classic, yarn berry (Plug'n'Play is the next row), pnpm locks v9 and v13, text `bun.lock`, vlt lock eras C–F | Supported | Supported | Supported |
| npm: Yarn Plug'n'Play (use `nodeLinker: node-modules`, or `yarn patch <pkg>`) | Not supported | Not supported | Not supported (a checkout with no PnP loader on disk is not refused: its lock is rewritten, see yarn berry in the [npm hosted-mode notes](#npm-hosted-mode-notes)) |
| npm: binary `bun.lockb` | Supported (agent mode patches `node_modules`, not the lock) | Legacy | Legacy |
| npm: pnpm 7/8 locks (lockfileVersion 5.4 / 6.0) | Supported | Legacy | Supported |
| npm: older pnpm locks (pnpm 1–6, `shrinkwrap.yaml`) | Supported | Not supported | Supported (see [npm hosted-mode notes](#npm-hosted-mode-notes) for the version floors) |
| npm: vlt lock eras A0–B (before 1.0.0-rc.15) | Supported | Legacy (A0 is refused) | Legacy |
| PyPI (PDM is the next row), Cargo, RubyGems, Go, NuGet, Composer | Supported | Supported | Supported, with the per-ecosystem limits in the matrix |
| PyPI: PDM (`pdm.lock`) | Supported | Experimental: the lock of PDM 2.29.8 and later is refused | Experimental, the same |
| Maven (`pom.xml` builds) | Supported, with the [sidecar caveats](#maven--nuget-caveats) | Beta | Beta |
| Gradle | Supported, with the [`files-2.1` advisories](#gradle) | Beta (Gradle 6.8+) | Beta (Gradle 6.8+) |
| sbt / Mill / scala-cli | Beta | Beta (sbt and scala-cli directory builds; Mill is not wired) | Beta (Mill and scala-cli get manual snippets only) |
| Deno | Supported | Not supported | Not supported |
| A project in a Bazel workspace: everything socket-patch does differently there, `vex` included (see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported)) | No tier: agent mode is not for a Bazel build | Experimental where that section's table says Supported; elsewhere what the table says | Experimental, the same |

**Hosted and vendored Maven and Gradle are Beta in v5.** Each wiring is built to fail
closed: hosted mode and vendored Maven pin a Socket-only `-socket.<hex8>` version, and
vendored Gradle checks the SHA-256 of the vendored artifact, so a build that cannot get
the patched artifact fails instead of silently building the upstream jar. But the pom
and Gradle rewriters still have open gaps. For example: multi-module builds, `<classifier>`
dependencies, dependencies declared inside profiles, plugins or comments, `${property}`
coordinates, imported BOMs, and repository mirrors. The open
[`pm:maven`](https://github.com/SocketDev/socket-patch/issues?q=is%3Aissue+is%3Aopen+label%3Apm%3Amaven)
and [`pm:gradle`](https://github.com/SocketDev/socket-patch/issues?q=is%3Aissue+is%3Aopen+label%3Apm%3Agradle)
issues track them. Before you rely on a JVM `--vex` attestation, run the build and check
that it resolves the patched artifact of each patched dependency.

**Hosted and vendored PDM are Experimental from v5.2.0**, a move down from Supported.
PDM 2.29.8 and later write `pdm.lock` with `lock_version = "4.6.0"`, which both modes
refuse and leave unchanged (`redirect_pdm_refused` in hosted mode,
`pypi_pdm_lock_version_unsupported` in vendored mode), so neither patches a lock the
current PDM writes. The locks of PDM 0.12–1.4 and 2.8.1–2.29.7 (`lock_version` 2 and
4.3–4.5.1) are rewritten as before, and agent mode does not depend on the lock format.
See [PDM compatibility](testing/pdm-compatibility.md).

### Legacy formats: upgrade and undo

Each Legacy format has an upgrade path and an undo path. Both work in v5:

| Format | Leave the legacy format | Undo socket-patch's changes |
|---|---|---|
| Binary `bun.lockb` | Bun 1.2+ writes text `bun.lock` by default. Undo socket-patch's changes (next column), convert with `bun install --save-text-lockfile --frozen-lockfile --lockfile-only`, delete `bun.lockb`, then rerun `socket-patch scan --mode <mode>` with the mode you used before | Vendored: `socket-patch rollback`. Hosted: `rollback` refuses a hosted `bun.lockb` pin, because the binary lock cannot be re-derived. Restore the lock from version control (`git checkout -- bun.lockb`), as the refusal says |
| pnpm 7/8 lock, vendored | Run `socket-patch rollback`, re-lock with pnpm 9 or later, then rerun `socket-patch scan --mode vendored`. The lockfileVersion 9.0 format uses relative paths (see `vendor_pnpm_legacy_absolute_specifier` in the matrix) | `socket-patch rollback` |
| vlt eras A0–B | Run `socket-patch rollback`, re-lock with vlt 1.0 or later, then rerun `socket-patch scan --mode <mode>` with the mode you used before | `socket-patch rollback` |

### Support policy

- **v5.x minor and patch releases** do not remove a format or mode from the matrix,
  and do not make a format refuse that v5.0 accepts. Bug fixes can still refuse a
  specific input that would otherwise produce a wrong result. Each refusal has an error
  code and a remedy.
- **The Experimental tier is outside that rule.** What it covers was not in v5.0, or was
  moved down to the tier. A v5.x
  release can change what its commands do, write, refuse and report there, and says so in
  the release notes.
- **A tier can move up** (Experimental to Beta, Beta to Supported) in any release. A move down, or a new
  Legacy entry, is announced in the release notes and on this page.
- **Removing write support for a Legacy format** can happen only in a major release.
  The removed path becomes a refusal with an error code and a re-lock remedy. socket-patch
  keeps reading the format for `list`, `vex` and `rollback`, so state that an older
  socket-patch wrote can still be undone (or is refused with a version-control remedy,
  as hosted `bun.lockb` is today).

## npm hosted-mode notes

- **npm (package-lock.json / npm-shrinkwrap.json)** — every present npm lock is
  rewritten (npm <= 11 installs from a committed shrinkwrap, npm 12 only from
  package-lock.json). npm 12 never reads npm-shrinkwrap.json: on a
  shrinkwrap-only project it resolves the tree from the registry and writes a
  fresh package-lock.json, so the patch reaches npm <= 11 only. Hosted and
  vendored runs still rewire the shrinkwrap but warn
  (`redirect_npm_shrinkwrap_only` / `vendor_npm_shrinkwrap_only`), and `vex`
  omits those patches (`vex_npm_shrinkwrap_only`) while `list`, `rollback` and
  `remove` still manage them; rename the lock to package-lock.json (or commit
  a copy under that name) and re-run. A project whose own rc file tells the
  package manager not to read the lock (npm `package-lock=false`, yarn 1
  `--install.no-lockfile`, a yarn berry `lockfileFilename` naming another
  file) installs from the registry whatever the lock pins: `vex` then attests
  a hosted pin only from an installed tree that verifies, and omits a
  vendored pin (`vex_lock_not_read`). A Deno project's `deno install` reads
  only `deno.lock`, never an npm-family lock, so a hosted or vendored npm pin
  of a `name@version` that `deno.lock` also locks warns
  (`redirect_npm_deno_lock` / `vendor_npm_deno_lock`) and `vex` omits it
  (`vex_deno_lock_copy`); patch Deno installs with `--mode agent` after
  `deno install`. npm 12 defaults `allow-remote=none` and refuses the
  redirected tarballs (EALLOWREMOTE) unless the project `.npmrc` sets
  `allow-remote=all`, so the hosted run writes it (new file, or one appended
  line; once `rollback` / `remove` / the vendored takeover has restored the last
  hosted lock entry, a file holding only that line is deleted, otherwise the line
  stays with an `npm_allow_remote_left` warning) and always warns
  `redirect_npm_allow_remote` with the tradeoff (any url-resolved dependency is
  then admitted; sha512 pins stay enforced). Commit `.npmrc` with the lock. An
  explicit user `allow-remote=none` / `root` is respected (never rewritten or
  overridden) — in the project `.npmrc`, the user / global / builtin npm config,
  or an `npm_config_allow_remote` environment variable — and
  `--no-npm-allow-remote-config` opts out (install with
  `npm ci --allow-remote=all`). Vendored `file:` tarballs are unaffected by
  `allow-remote`: npm >= 11.14 gates them by `allow-file` (default `all`). An
  explicit `allow-file=none`, or `allow-file=root` while a vendored copy is
  transitive, makes every install fail EALLOWFILE; the vendored run keeps the
  setting, warns `vendor_npm_allow_file` with the remedy (`allow-file=all` in
  `.npmrc`, or `npm ci --allow-file=all`), and `vendor --check` fails. npm >= 8's
  `replace-registry-host` set to `always` (or to the hosted patch host) makes npm
  rewrite the hosted pins to the configured registry, so every install fails
  E404: the hosted run reads it from the same env / project / user / global /
  builtin layers and warns `redirect_npm_replace_registry_host` (set
  `replace-registry-host=npmjs` in the project `.npmrc`, or use vendored mode).
  npm >= 8's `omit-lockfile-registry-resolved=true` makes the next lock save
  (any `npm install`) drop the hosted pins' `resolved` URLs but keep their
  patched `integrity`, so every cold-cache install fails EINTEGRITY: the hosted
  run reads it from the same layers and warns
  `redirect_npm_omit_lockfile_registry_resolved` (set
  `omit-lockfile-registry-resolved=false` in the project `.npmrc`, or use
  vendored mode; a hosted re-run re-pins a stripped lock).
  npm 12 runs a dependency's install script only when `package.json`
  `allowScripts` approves it, and matches a version-pinned key
  (`"esbuild@0.19.12": true`, what `npm approve-scripts` writes) only against a
  registry tarball URL. Hosted and vendored lock entries are not one, so when a
  patched package with an install script is approved only by version, the run
  leaves the policy alone and warns `redirect_npm_allow_scripts` /
  `vendor_npm_allow_scripts`: approve it by name (`"esbuild": true`) to keep
  the script running (#1595).
  npm 6 ignores `resolved` for registry
  dependencies, so a redirected lockfileVersion 1 lock fails closed with
  EINTEGRITY under npm 6 (`redirect_npm_legacy_client`) and installs under npm
  >= 7. A lockfileVersion 2 lock's legacy `dependencies` mirror is rewired with
  `packages`, npm alias nodes (`"lp": {"version": "npm:left-pad@1.3.0"}`)
  included. npm 6 installs an aliased dependency from the configured registry
  whatever its `resolved` says, so under npm 6 an aliased hosted pin in a v2
  lock fails closed with EINTEGRITY too (`redirect_npm_legacy_alias_client`).
  Lockfile-only `vex` attests nothing for a package whose `packages` entry is
  wired while the v2 mirror still resolves it from the registry. A mirror
  node with no `resolved` but the patched `integrity` (what npm 7–12
  `npm install` leaves on a vendored v2 lock, since npm never writes a
  `file:` `resolved` there) still counts as wired for `vex` and
  `vendor --check`: npm 6 fails closed on that pin. After a vendored scan
  on a machine that already has `node_modules`, run `npm ci`: `npm install`
  can report `up to date` and keep the upstream package. Vendoring
  needs a lockfileVersion 2/3 lock (npm 6 still installs a vendored v2 lock
  from its legacy mirror, alias nodes included) and rewires both locks in npm
  12's dual-lock state. Majors 6–12 are measured in
  [npm compatibility](testing/npm-compatibility.md).
- **pnpm** — hosted rewriting supports legacy `shrinkwrap.yaml` (pnpm 1/2; never
  rewritten beside a `pnpm-lock.yaml`, which pnpm >= 3 reads instead; a
  project pinning pnpm 1/2 keeps `shrinkwrap.yaml` and leaves the stray lock),
  lockfileVersion 5.x (pnpm 3–7), 6.0 (pnpm 8), 9.0 (pnpm 9–12), and 13.0
  (pnpm 13.0.0-alpha.0 and pnpm 12 with `lockfile.format: v13`).
  **pnpm 13** keeps the name `pnpm-lock.yaml` for its JSON project lock.
  When the project pins pnpm 13, hosted registry routes use URL-keyed
  `registries` prefixes even before the first install migrates a v9 lock.
  Run pnpm once to update the lock when changing package-manager versions
  before requiring frozen installs.
  Hosted and vendored mode read the project and keep any preceding YAML
  bootstrap document intact. A patched release keeps its peer variants.
  Vendoring writes the override to `pnpm-workspace.yaml` and the lock's
  `settings.overrides`. Vendoring adds no overrides to `package.json` in
  this format. When a replacement patch retires a tarball from a v9 lock,
  the CLI also undoes that patch's recorded manifest edits.
  When a project uses a catalog, vendoring saves the catalog range and
  removes only the consumed lock entry. Rollback restores the range.
  Vendored mode refuses a package that a project declares by a dist-tag
  (`latest`), a tarball URL or an `npm:` alias
  (`vendor_lock_entry_unsupported`): pnpm applies the vendored override
  only to a semver range, so the lock would fail a frozen install. Declare
  a version or a range and run `pnpm install`, or use hosted mode.
  If pnpm migrates a vendored v9 lock to v13, rollback can read the
  original YAML records. Before downgrading a v13 lock to v9, revert
  vendored patches first. If you already downgraded, set `lockfile.format`
  to `v13`, regenerate the lock with pnpm and retry the revert.
  Both modes honor `lockfile.integrityTarget: tar` in v9 YAML and v13 JSON.
  This setting pins the uncompressed tar. When vendoring a transitive
  dependency, pnpm also needs an override for each registry parent
  of the vendored dependency. The CLI scopes these to exact parent versions
  and refuses a selector that could also move another child version.
  Reapplying the patch removes obsolete parent selectors for that release.
  Revert vendored patches before switching between `tar` and `resource`.
  If you already switched, put the previous `lockfile.integrityTarget`
  back in `pnpm-workspace.yaml`, run `pnpm install --no-frozen-lockfile`,
  then `socket-patch vendor --revert`. You can now change the target,
  regenerate the lock, and reapply the patches.
  A registry revision binds a release to its own URL and checksum.
  Hosted and vendored mode report the pin and keep that release unchanged.
  Project dependencies use relative paths. When a local `file:` directory
  depends on a vendored release, pnpm records an absolute specifier in the
  directory's entry. The CLI reports `vendor_pnpm_directory_absolute_specifier`.
  After moving that checkout, run `pnpm install --offline --no-frozen-lockfile`
  once to refresh the path before the next frozen install.
  See the [pnpm compatibility tests](testing/pnpm-compatibility.md).
  Early pnpm 1 locks with shrinkwrapVersion 3 and no positive minor version
  are refused because those installers discard hosted URLs; the tested
  pnpm 1 floor is 1.43.1. Upgrade and regenerate that lock, or use agent mode.
  Block and flow resolutions, scoped names, aliases, nested peer contexts,
  workspaces, nested Rush locks, and LF/CRLF line endings are handled. Every
  matching package instance is rewritten; an unsupported instance prevents
  confirming that dependency across the lockfile set. Rollback preserves the
  original resolution fragments.
  A `file:` directory or tarball dependency on the same `name@version` (a
  workspace member depending on `file:../../forks/left-pad` beside another
  member's registry `left-pad@1.3.0`) keeps installing the user's own bytes:
  no pin or `overrides` entry reaches it. The registry entry is still wired,
  and the scan names the copy (`redirect_copy_unpatched` in hosted mode,
  `vendor_copy_unpatched` in vendored mode); `vex` attests nothing for the
  package while the copy is in the lock. A directory's version is read from
  its `package.json` (#935); one that cannot be read (outside the project,
  missing) may be any version, so `vex` withholds every pin of the package
  the lock keys it by. The same holds for a copy pnpm fetches from a git
  remote or a url tarball (`left-pad@git+https://…` with its `version:`
  line), and, in pnpm 8 and older locks, for a second registry key of the
  same `name@version` (one per peer set) left on the registry.
  A workspace with `sharedWorkspaceLockfile: false` (`shared-workspace-lockfile=false`
  in `.npmrc` on pnpm 10 and older) installs each member from its own lock:
  in hosted mode from the workspace root, every `packages:` member's `pnpm-lock.yaml` is
  pinned beside the root's (pnpm 7 writes no root lock at all), and `list`,
  `vex` and `rollback` read the member locks too. Member locks beside a root
  lock that lists member importers are stale and ignored. A member list the
  CLI cannot read (including a `pnpm-workspace.yaml` with no `packages:` key)
  is refused with `redirect_pnpm_member_locks_unresolved`.
  For v9 and v13 root locks, vendored mode refuses separate member locks or
  an unreadable member list before writing (`vendor_pnpm_member_locks`).
  Frozen installs require the same override in every member lock, even
  when a member does not use the dependency. Use hosted mode or enable
  shared locking and run `pnpm install` first.
  With `gitBranchLockfile` on (`git-branch-lockfile=true` in `.npmrc` on
  pnpm 10 and older), pnpm installs a branch from its own
  `pnpm-lock.<branch>.yaml` (in each member's directory too, when members
  keep their own locks), which neither mode can pin: while such a lock
  exists, hosted mode refuses the pnpm pins with
  `redirect_pnpm_git_branch_lockfile` and vendored mode with
  `vendor_pnpm_git_branch_lockfile`. Turn the setting off and run
  `pnpm install --merge-git-branch-lockfiles`, then re-run. With no branch
  lock, `pnpm-lock.yaml` is the lock pnpm installs from and is pinned as usual.
  With the `lockfile` setting off (`lockfile: false` in `pnpm-workspace.yaml`
  on pnpm 11 and newer, `lockfile=false` in `.npmrc` on pnpm 10 and older,
  or npm's `package-lock=false` that pnpm falls back to),
  pnpm never reads `pnpm-lock.yaml` and installs from the registry, so hosted
  mode refuses the pnpm pins with `redirect_pnpm_lockfile_disabled` and
  lock-only `vex` attests no hosted pin from that lock. Use `--mode vendored`,
  which pnpm applies through `overrides` without a lock; `vex` attests such a
  vendored pin only while the override map that pnpm reads still routes the
  package to its artifact, and omits it otherwise (`vex_lock_not_read`).
  Which map that is follows the pnpm release, as described next. Here the
  releases are the one that installed the checkout
  (`node_modules/.modules.yaml`) and the `packageManager` pin, which pnpm
  switches to at the next install, and the override has to be where each
  of them reads it: without a lock nothing fails when it sits elsewhere.
  When `.npmrc` turns the lock off and neither names a release of pnpm 10
  or older, the override has to be in `package.json`.
  **A vendored override has to stay declared.** pnpm installs a lock only
  when the lock's `overrides:` equal the ones its settings declare: with a
  vendored override missing from the place pnpm reads, a frozen install
  fails (`ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`) and a plain `pnpm install`
  takes the package from the registry again. pnpm older than 10.5.1 reads
  `package.json` alone (`pnpm.overrides`, over the top-level
  `resolutions`); pnpm 10.5.1 through 10.x reads `package.json` when it
  declares any override, and `overrides:` in `pnpm-workspace.yaml` when it
  declares none; pnpm 11 and newer read the workspace file alone. Which
  pnpm that is comes from the pins `package.json` commits
  (`packageManager`, `devEngines`, `engines.pnpm`), each counted when
  every release it admits reads the same place, and else from the lock (a
  pnpm 7 or 8 lock, or pnpm 11's env document). The install record in
  `node_modules` is not read, so a commit reads the same on every machine.
  With no pin either file counts, and with pins that name different
  releases the override counts when one of them reads it.
  So a `pnpm-workspace.yaml` left out of the commit, a `package.json` put
  back by a merge, or a move from pnpm 9 to 11 leaves the lock wired and
  the patch uninstallable. `vendor --check` then fails the package (`wiring
  incomplete`, naming the file) and `vex` omits it (`patched_ref_invalid`,
  `vendor_unwired`). Re-running `socket-patch vendor` declares the override
  again; before pnpm 10.5.1 it writes no `pnpm.overrides` table while
  `pnpm-workspace.yaml` carries overrides the lock records, and the message
  then gives the entry to add. Not checked this way: a Rush lock, a lock
  entry that records no override, and a declaration `socket-patch` cannot
  read (an inline `overrides:` mapping, a `package.json` that is not JSON).
  **pnpm 11.0.0 to 11.0.2 unwire a vendored package when they rewrite the
  lock.** An install that changes `pnpm-lock.yaml`, or `pnpm add`, writes
  the entry of a `file:` tarball without its `tarball` on these three
  releases (11.0.3 and later, and pnpm 9, 10 and 12, keep it). The
  installed tree still holds the patched files, but a frozen install of
  that lock from an empty store asks the registry for the release and
  fails on the vendored integrity (`ERR_PNPM_TARBALL_INTEGRITY`), so it
  never installs the unpatched package. `vendor --check` fails the entry
  (`wiring incomplete`, naming the lock) and `vex` omits it
  (`vendor_unwired`). The entry still counts as in use: `scan --prune`
  keeps the vendored patch, and running `socket-patch scan --mode
  vendored` again writes the entry back, with or without an installed
  tree. pnpm 11.0.3 or later keeps it.
  **One mode for a package and its dependency.** pnpm 12.23 and newer refuse
  a lock in which a package fetched from a hosted patch depends on a local
  file (`ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED`), on every install, frozen or
  not. A vendored patch is a local file, so a package patched in hosted mode
  cannot depend on a package patched in vendored mode. Whichever run would
  create that pair is refused before anything is written, on every pnpm:
  hosted mode leaves the package unpinned and warns
  `redirect_pnpm_local_dependency`, and vendored mode refuses the dependency
  with `vendor_lock_entry_unsupported`. Patch both in one mode:
  `socket-patch scan --mode hosted` takes a vendored dependency over, and
  `socket-patch vendor` moves every hosted patch to vendored mode in one run
  (`scan --mode vendored` moves a package in one run and its dependency in
  the next). A package on the default registry can depend on a vendored one
  as before.
  pnpm >=11 checks every lock entry that records a tarball URL against a
  registry, so a hosted pin needs a setting in the root `pnpm-workspace.yaml`.
  For 9.0 and 13.0 root or member locks the CLI writes one of two, unless opted out
  with `--no-trust-lockfile-config`.
  **The registry route.** The patch service answers an npm registry document
  for each patch, in the directory the patch's tarball is served from. That
  directory is the patch's registry address: it never changes for the life of
  the patch and answers for that one package only. When every hosted pin of
  those locks has such an address (the patch service granted it one in this
  run, or an earlier run routed the pin and the files still route it), and
  every pnpm pin of the project (the same sources as the pnpm 9.0–10.4 rule
  below) proves pnpm 11.20 or newer, the CLI declares one registry per patch.
  A version 9 lock requires at least one pnpm pin. If every project lock
  uses version 13, the lock format itself proves support even without a
  pin. A version 9 lock with pins below pnpm 13 uses `namedRegistries`
  and `overrides` together.

  ```yaml
  namedRegistries:
    socket-1417d719: https://patch.socket.dev/patch/npm/@a2ui/web_core/0.9.2/<token>/1417d719-…/
    socket-58f14d5a: https://patch.socket.dev/patch/npm/picomatch/2.3.1/<token>/58f14d5a-…/
  overrides:
    '@a2ui/web_core@0.9.2': 'socket-1417d719:0.9.2'
    'picomatch@2.3.1': 'socket-58f14d5a:2.3.1'
  ```

  A version 13 lock or a pnpm range that includes 13 uses the same
  overrides and names the registry with a `prefix` under its URL in
  `pnpm-workspace.yaml`. Prefixes require pnpm 11.23 or newer. If the
  project allows both pnpm 11.20–11.22 and pnpm 13, for example with
  `>=11.20`, the CLI uses the `trustLockfile` path below.

  ```yaml
  registries:
    'https://patch.socket.dev/patch/npm/picomatch/2.3.1/<token>/58f14d5a-…/': {prefix: socket-58f14d5a}
  overrides:
    'picomatch@2.3.1': 'socket-58f14d5a:2.3.1'
  ```

  The declaration lets pnpm verify the patched entries against the patch
  server while it keeps verifying every other entry, so nothing is trusted
  blindly. The override makes pnpm resolve the package there whenever it
  resolves again, so `pnpm add`, `pnpm update` and `pnpm dedupe` keep the
  patched tarball. pnpm writes an overridden release under its own key
  (`picomatch@socket-58f14d5a:2.3.1`) and records the overrides in the lock,
  so the CLI rewrites `pnpm-lock.yaml` to exactly that shape; a real pnpm
  re-locks it without changing a byte. Commit both files. pnpm installs that
  lock only while the workspace file declares both entries: with the override
  gone a frozen install fails (`ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`) and a plain
  install takes the upstream release back, and with the registry gone nothing
  installs (`ERR_PNPM_MISSING_NAMED_REGISTRY`). `vex` then reports the pin as
  `patched_ref_invalid`, naming what the file lacks, and attests the package
  only from an installed tree whose every copy verifies; a hosted re-scan
  declares the route again.

  A registry is named after its patch: `socket-` and the first eight hex
  digits of the patch UUID. If two patches of the project start with the same
  eight digits, or the project already has a registry of its own under that
  name, the name takes four more digits at a time until it is free.

  **Install scripts you approved.** pnpm 12 matches an `allowBuilds`
  approval against the id it installs a package as, and installs a routed
  release as `picomatch@socket-58f14d5a:2.3.1`. An approval under the name
  (`picomatch: true`, `'picomatch@2.3.1': true`) would stop applying, and
  every install would fail with `ERR_PNPM_IGNORED_BUILDS`. pnpm 11 matches
  the name and refuses a file that holds the id's key, so no set of entries
  installs on both. The CLI therefore goes by the pnpm your package.json pins
  (`packageManager`, `devEngines.packageManager` or `engines.pnpm`):

  - pinned to pnpm 12 or later: your approval is repeated under the id, in
    the same map; your own entry is left as it is. Commit the line with the
    rest:

    ```yaml
    allowBuilds:
      picomatch: true
      'picomatch@socket-58f14d5a:2.3.1': true # socket-patch: the approval of picomatch, as pnpm 12 reads it
    ```

  - pinned to pnpm 11: nothing is added, the name still matches.
  - not pinned, or pinned to a range that admits both (`>=11.20`): the project
    stays on `trustLockfile`, where the approval keeps applying, and the
    warning says so. Pin pnpm and re-run the scan to switch over.

  The added line follows your decision (it goes when you remove the approval
  or turn it into `false`) and leaves with the route. Its comment is what
  marks it as the CLI's: an entry under the same key without it, such as the
  one `pnpm approve-builds` writes, is yours and is never changed or
  removed. A denial (`false`) applies by name on every pnpm and needs
  nothing.

  When a patch is replaced by a newer one for the same release, the new patch
  has a new UUID, so its registry has a new name and a new address. The next
  scan then changes the registry declaration, the override's value and, in
  the lock, the `overrides:` record and every key and reference of that
  release (`picomatch@socket-58f14d5a:2.3.1` becomes
  `picomatch@socket-<new id>:2.3.1`), along with the tarball and its
  integrity. Expect that diff, and commit it like any other scan result.

  What is yours stays yours. Your own registry declarations and `overrides`
  entries are kept byte for byte, including a registry of yours named
  `socket` or one that happens to have a name of the CLI's shape: a registry
  is the CLI's only when its name is `socket-` plus the leading digits of a
  patch UUID and its address is that patch's directory on the patch server.
  If you override a package the CLI would route (by any selector for that
  package), your override is left alone and the run uses `trustLockfile`
  instead, and says so. A package you install from a registry of your own
  is yours whatever the registry is called: `leaf@socket:1.0.0` from a
  registry you named `socket` is never taken for npm's `leaf@1.0.0`.

  The route is cleaned up automatically when a patch is no longer needed, so
  nothing of it is left for you to delete. Cleanup is per patch: a patch's
  registry, its override, the approval repeated for it and the lock's record
  of that override go together.
  They are unused once no lockfile resolves that release through the
  registry: you removed the dependency, upgraded it past the patched release,
  the patch was withdrawn or replaced, you ran `remove`, or the project left
  hosted mode. These commands take unused entries out:

  - `socket-patch scan` in hosted mode, on every run and with no extra flag.
    It drops the registry and the override of a package that left the lock
    from the workspace file and the lock together, and restores a withdrawn
    patch's release to the public registry.
  - `socket-patch repair`, in its cleanup phase. It reads only
    `pnpm-workspace.yaml` and the pnpm locks, so it works offline
    (`repair --offline`) and in CI without a token. It cannot know that a
    patch was withdrawn; that is the next scan's to restore.
    `repair --download-only` skips the cleanup.
    If your patches come from a patch server other than Socket's own, tell
    this command and `scan --prune` which one with `--patch-server-url`
    (or `SOCKET_PATCH_SERVER_URL`): they have no patch service answer to
    recognise it by. Without it they leave that server's registries
    alone, and say so, naming the host and that setting.
  - `socket-patch scan --prune` in any other mode or with no `--mode`, in the
    same pass that prunes `.socket/`.
  - `rollback`, `remove` and a switch to `--mode vendored`, for the packages
    they restore: the lock keys, the importer specifiers and the upstream
    resolution come back, and the package's registry, its override and the
    lock's record of it go in the same run. Other patches are not touched.

  `--prune` with `--mode hosted` adds nothing to remove: hosted mode keeps no
  `.socket/` state, which is what the flag sweeps in the other modes (the run
  says so), and the registry entries already go on every hosted scan. With
  the flag, `--json` output also counts them in `gc.removedRegistryEntries`.

  Every one of these lists what it removes (one line per entry, or one
  `registry_entry_unused` event under `--json`), and `--dry-run` lists the
  same and writes nothing. A registry's address is never printed, because it
  contains your access token for the patch. The workspace file and the lock
  always change together, so `pnpm install --frozen-lockfile` keeps passing.
  With several locks under one workspace file
  (`sharedWorkspaceLockfile: false`) an entry goes only when none of them
  uses it. Your own registries and overrides are never touched. A
  `pnpm-workspace.yaml` the CLI created is deleted, by whichever of these
  commands takes the last of the route out, once nothing else is in it; a
  file of yours gets its own bytes back. If a later scan finds that the
  project no longer qualifies (for example a new patch that has no registry
  address yet), it converts the project back to `trustLockfile` in the same
  run rather than leave a lock that is half routed. A scan that is granted
  only some of the project's patches (a scan of one subtree, a search that
  lists fewer patches) does not do that: the packages it was not granted stay
  routed as they are.

  Switching the project to agent mode (`scan --mode agent`) does not undo
  hosted patches: the lockfile keeps installing them through their
  registries, so the route stays too, and the run warns
  `hosted_wiring_retained` with the packages it concerns. To leave hosted
  mode, run `socket-patch rollback` (or `remove <package>`), or switch with
  `scan --mode vendored`; each takes the pins and their route out together.
  Anything left unused afterwards is removed by `repair` or `scan --prune`.

  Two things to know before you rely on the route. While a release is
  routed, its override holds every dependent whose range admits the patched
  version at exactly that version, so `pnpm update` does not move the package
  past it until a later scan finds a patch for the newer release or you run
  `socket-patch remove <package>`. It also reaches a dependent that is
  locked on a newer release today: if one package needs `leaf` at exactly
  the patched `1.0.0` and another asks for `^1.0.0` and is locked on `1.5.0`,
  the scan routes `1.0.0`, leaves the other on `1.5.0`, and tells you so in
  a note; the next `pnpm update` or `pnpm dedupe` (and `pnpm add` on pnpm
  11) then moves that package to the patched `1.0.0` as well. Installs from
  the committed lock are not affected. And two lock shapes stay on
  `trustLockfile`, because pnpm 11 and pnpm 12 lock them differently or
  resolve them around an override: a package installed both with and without
  the patched release as its peer, and a patched release that is another
  package's optional peer.

  A `trustLockfile: true` that an earlier run wrote is removed in the run that
  takes the route, when the file is still exactly what that run wrote (the
  file it creates, or a comments-only file plus the lines it adds); any other
  one is left alone, and the warning says the hosted patches no longer need
  it. A `trustLockfile: false` or a `pnpm_config_trust_lockfile` variable does
  not matter here. An address is only ever declared as a named registry: it
  answers for its one patched package and nothing else. Its version document
  is dated by the upstream release (or undated when that is unknown), so
  pnpm's default `minimumReleaseAge` does not hold back a new patch. A pin
  proves pnpm 11.20 when the lowest version it admits is 11.20 or higher
  (`11.28.13`, `^11.20.0`, `>=12`). Older pnpm 11 releases write a different
  lock for the same override, and a registry declaration without the override
  loses patched packages when pnpm resolves again (the measurements are in
  [pnpm hosted compatibility](testing/pnpm-compatibility.md)).
  **`trustLockfile: true`.** In every other case the CLI configures
  `trustLockfile: true`, which switches pnpm's lockfile verification off for
  the whole lock. When the patch service gave at least one pin a registry
  address, the warning names what kept the project off the registry route: the
  packages that have no address (one is enough), pnpm pins that do not prove
  11.20, a Bazel hub that reads the lock in a shape that is not routed
  ([Bazel workspaces: npm](#bazel-workspaces-npm)), an override of yours for a
  patched package, a workspace file or a lock entry the edit cannot follow (an importer
  that takes the patched release through `catalog:`, for one).
  A project with no pnpm pin is told that
  pinning pnpm 11.20 or later (for example with `packageManager`) and
  re-running the scan switches it to the registry route (not under
  `--no-trust-lockfile-config`, which writes neither setting). The key goes in
  the root `pnpm-workspace.yaml` unless
  explicitly disabled by the project or, for pnpm >=11, by a
  `pnpm_config_trust_lockfile=false` environment variable the scan runs with
  (pnpm reads it ahead of the file, so nothing is written and the warning names
  the variable). pnpm >=11 reads a `pnpm_config_*` variable only when it is
  `true` or `false` (pnpm 12 trims surrounding spaces first, pnpm 11 does
  not); any other value (empty, `null`, `undefined`, `0`) is ignored for the
  file, so the CLI ignores it too and writes the key.
  This skips registry re-verification for the whole lock; tarball integrity
  remains enforced. pnpm <=10 needs neither setting. On pnpm 9 and 10,
  `pnpm update` and `pnpm dedupe` resolve a hosted entry from the registry
  again and drop the pin; re-run the scan afterwards. For both, an existing
  `pnpm-workspace.yaml` with no keys (empty or only comments) gets the
  root-only `packages:` list with the key, because pnpm 8–10.4 refuse a
  workspace file that has keys but no `packages`. When the lock lists
  workspace members (pnpm 8–10.4 read a keyless file as every nested
  package), the file is left alone. A project with no
  `pnpm-workspace.yaml` (or a keyless one) that pins pnpm 9.0–10.4 (`packageManager`,
  `devEngines`, `engines.pnpm`, or the pnpm that last installed
  `node_modules`) gets no file: there a root-only workspace makes
  `pnpm add <pkg>` fail with `ERR_PNPM_ADDING_TO_ROOT`. Re-run the scan after
  upgrading to pnpm >=11. When no pin says which pnpm runs, the file is
  created, and pnpm 9.0–10.4 then need `pnpm add -w <pkg>`. Vendored mode
  follows the same rule for its `overrides:` mirror.
  Known limit on Windows: in a project that has a `pnpm-workspace.yaml` (the
  one the CLI created counts), pnpm 11 started from a directory spelled with
  an 8.3 short name (`C:\Users\LONGNA~1\app`) records what `pnpm add`,
  `pnpm remove` and `pnpm update` change under a second `importers:` entry of
  the lock, keyed `../…`, and leaves the project's own entry (`.`) as it was;
  this is pnpm's own behaviour, and running pnpm from the directory's long
  name (`C:\Users\longname\app`) avoids it.
  **Vendored build approvals (#1597):** pnpm 10.34.2+ and 11.5.3+ match
  `allowBuilds` / `onlyBuiltDependencies` against the id a package installs
  as, and a vendored package installs as `name@file:.socket/vendor/npm/…`.
  A decision keyed by the name (`sp-build`, `sp-build@1.0.0`) would stop
  applying: pnpm 10 skips the approved script, pnpm 11 and 12 fail every
  install with `ERR_PNPM_IGNORED_BUILDS`. Vendoring adds the same decision
  under the vendored key next to the user's entry (`pnpm-workspace.yaml`, or
  `package.json#pnpm` for pnpm 10), replaces a key an older patch left, and
  revert removes it. The key is written only when the project's pnpm pins
  (`packageManager`, `devEngines`, `engines.pnpm`, or the pnpm that last
  installed `node_modules`) say 10.34.2+ (within 10.x), 11.5.3+ (within 11.x) or
  12+: pnpm 10.20–10.34.1 and 11.0–11.5.2 refuse such a key (`ERR_PNPM_INVALID_VERSION_UNION`) and still match the name, so
  nothing is needed there. Without a usable pin, or for a decision the
  rewriter can't extend (a flow-style value such as
  `onlyBuiltDependencies: [pkg]`, a non-boolean `allowBuilds` value), the
  setting is left alone with the `vendor_pnpm_build_approval_lost` warning
  naming the key to add. Re-run the scan after upgrading pnpm past 10.34.1 or 11.5.2.
  **Reinstall after redirecting:** a successful warm-cache install can retain
  upstream bytes. Use a clean install tree and an empty store; `--force` is not
  a reliable substitute. Run `socket-patch vex` after installation to verify
  the patched files. See the [compatibility matrix and workflow](testing/pnpm-compatibility.md).
- **yarn classic** — the `yarn.lock` entry's `resolved` / `integrity` are
  rewritten to the hosted tarball. `resolved` always carries the tarball's
  `#<sha1>` fragment: yarn 1 names its cache slot after it, so a fragmentless
  URL would share the slot of an unpatched copy of the same version and a warm
  cache would install those bytes (or fail the integrity check). The scan
  takes the sha1 from the grant and the tarball's own `package.json` from the
  Socket API's answer for the patch. Skipping the download requires a valid
  sha512, a nonempty sha1 and a usable `package.json` of at most 4 MiB.
  Otherwise the scan downloads the tarball, checks it against the grant's
  sha512 and any nonempty sha1, then reads its `package.json`. It uses the
  downloaded tarball's sha1 when the grant has none. It compares the
  `package.json` with the lock: yarn 1 installs only the dependencies the lock
  names, so when the patch adds a dependency (or changes a range) that no
  `yarn.lock` block locks, the pin is refused with
  `redirect_yarn_classic_dep_manifest_unlocked` (lock the new descriptor first,
  for example with `yarn add`, then re-run). A dependency the entry's sub-map
  already names is left alone even when no block is keyed by it: yarn keys
  those blocks by the registry metadata's ranges, which can differ from the
  tarball's `package.json`. When every descriptor is already locked, the
  entry's dependency sub-maps are rewritten to match, normalised the way yarn
  1 writes them (`redirect_yarn_classic_dep_manifest_rewritten`). Vendored mode refuses the
  same case with `vendor_dep_manifest_unlocked`. If the download, the check or
  the `package.json` read fails, the patch is skipped as
  `npm_tarball_unavailable`. A project that sets `yarn-offline-mirror`
  is refused with `redirect_yarn_classic_offline_mirror`. The mirror is
  resolved the way yarn 1 resolves it: the project's `.yarnrc` / `.npmrc`,
  the user's (`~/.yarnrc`, which `yarn config set` writes, and `~/.npmrc`),
  `<prefix>/etc/yarnrc` / `npmrc`, every ancestor directory's, and the
  `YARN_*` / `npm_config_*` environment variables. A file saved with a UTF-8
  BOM counts too, and `false` in a higher-precedence layer turns the mirror
  off. In a workspace, a mirror that yarn 1 run in a member directory
  would use is refused the same way, since installs run there read the
  root's lock. Such a run reads the member's own `.yarnrc` / `.npmrc` as
  the project files and the root's only as an ancestor's, below the user
  and global ones, so a root `false` does not turn off a user mirror for
  it; set `false` in the member too. Yarn looks mirror tarballs up by
  file name, and the hosted tarball has the same name as the upstream one
  already in the mirror, so installs would get the unpatched bytes and fail
  the integrity check. Use `--mode vendored` there; it works with a mirror.
- **yarn berry** — the redirect pins the way yarn does for a root `resolutions`
  entry (cacheKey `10c0` / yarn 4): `package.json` routes the locked descriptor
  (`"left-pad@npm:^1.3.0"`) to the hosted tarball and only that `yarn.lock` entry
  is re-keyed by it. A dependency declared through a yarn catalog (`"catalog:"`,
  yarn 4.10+) is matched before yarn expands the catalog, so each `.yarnrc.yml`
  catalog that resolves to the locked range is routed too (`"left-pad@catalog:"`,
  `"left-pad@catalog:<name>"`). Yarn then fetches it without npm registry credentials and
  hardened mode accepts it. The re-keyed entry is written the way yarn writes
  it, with its fields in yarn's order and its `bin:` map taken from the served
  tarball's own `package.json`. Yarn's npm resolver gives a package that runs
  `node-gyp` in a script (every package shipping a `binding.gyp`: nan,
  bufferutil, utf-8-validate, …) an implicit `node-gyp: "npm:latest"`
  dependency, which yarn never gives a tarball entry, so the pin drops it and,
  when nothing else needs node-gyp, the lock entries only it reached; vendored
  mode does the same, and `vendor --revert` puts them back. Hosted `rollback`
  puts the dependency back while the lock still resolves node-gyp; otherwise it
  warns `yarn_berry_node_gyp_unresolved` (run `yarn install` once). For an entry
  that has a `bin:` map or that implicit dependency, the scan reads that
  `package.json` from the Socket API's answer for the patch. If the field
  is missing, unusable or larger than 4 MiB, the scan downloads the tarball.
  Berry allows an absent sha512. An empty or malformed sha512 that passes
  grant validation goes through download verification. If the download or
  verification fails, the patch is skipped as `npm_manifest_unavailable`. A user-authored `resolutions` entry for the package
  is never overwritten (`redirect_yarn_berry_resolutions_conflict`), and
  `.yarnrc.yml`'s `compressionLevel` must stay 0. A range of the package
  added after the pin (say a workspace member's `"left-pad": "1.3.0"`) is not
  routed by any selector, so yarn locks it as a separate registry entry and
  installs that copy unpatched; re-running `scan --mode hosted` adds a selector
  for it and folds its entry into the pinned one. `rollback` and `remove` merge
  the restored registry entry into such an entry (or into an `npm:` alias entry
  of the package), as yarn writes two entries with one resolution, so
  `--immutable` installs keep passing; `vendor --revert` does the same for a
  vendored package. The node-modules linker (`nodeLinker: node-modules` in
  `.yarnrc.yml`) is e2e-covered. Yarn Plug'n'Play is not supported in any
  mode: switch to the node-modules linker, or keep Plug'n'Play and patch
  with `yarn patch <pkg>`, as the warning says. In a project that holds a PnP loader (`.pnp.cjs`,
  `.pnp.js`, `.pnp.loader.mjs`) while `nodeLinker` is `pnp` or unset, `scan` in
  every mode reads no npm dependency, patches none, warns
  `yarn_pnp_unsupported` and exits 0; `apply` exits 1 with the same code; and
  `vendor` refuses with `vendor_yarn_berry_unsupported`, as it does on a PnP
  checkout with no loader yet. A hosted scan of such a loader-less checkout
  still rewrites the lock, and that state is not supported either.
  CRLF locks — what yarn writes on Windows,
  and what a `core.autocrlf` checkout produces anywhere — are rewritten in their own
  line ending (a BOM is kept); a lock or root `package.json` mixing CRLF and LF is
  refused (`redirect_yarn_berry_mixed_line_endings`, the same decision vendored mode
  takes) until `yarn install` normalizes it. See
  [yarn berry compatibility](testing/yarn-berry-compatibility.md).
- **yarn `npm:` aliases (classic & berry)** — a lock entry that consumes the patched
  package only through an alias descriptor (`"safe-pad@npm:left-pad@^1.3.0"`) is left
  untouched, with a `redirect_yarn_classic_alias_skipped` /
  `redirect_yarn_berry_alias_skipped` warning naming the entry — that copy keeps the
  unpatched artifact. The reverse shape — an alias of the patched NAME pointing at a
  different package (`"left-pad@npm:some-fork@^1.3.0"`, the fork-substitution idiom) —
  is never rewritten: it resolves a different package.
- **yarn copies under another dependency name (classic & berry)** — yarn keys a `file:`
  tarball or directory, a URL tarball and a berry `portal:` / `link:` / `exec:` / git
  dependency by the name the depender gave it: `"lp2": "file:./left-pad-1.3.0.tgz"` locks as `lp2@file:…`,
  while `node_modules/lp2` is left-pad@1.3.0. No pin or vendored wiring of `left-pad`
  reaches that copy, so it stays unpatched. Which package such a copy is comes from the
  copy itself (the tarball's or directory's `package.json`, or the registry package a
  URL's path names; a berry `portal:` / `link:` target's `package.json` also gives the
  version, since the lock records `0.0.0-use.local`). The copy is read wherever yarn
  installs it from, including a `file:` path outside the project (`file:../shared/lp`),
  and a tarball's `package.json` is found under whatever top-level directory it has, as
  yarn strips the first path segment. A copy whose package can't be read (a non-registry
  URL, a missing directory, a berry `exec:` script or a berry git remote such as
  `git+ssh://…`, which hold no package until yarn builds or clones them) is treated as
  possibly any package at its lock version: it
  is named as a copy it may be, and `vex` attests nothing that lock wires at that
  version. An absolute path (`portal:/home/me/lp`, `file:/abs/lp.tgz`) is never read, as
  the lock is untrusted input; a `portal:` / `link:` copy whose `package.json` isn't
  read (an absolute path, or a relative target that is missing or empty, such as a git
  submodule CI didn't check out, or whose `package.json` is no JSON, such as a Git LFS
  pointer, or whose `package.json` names no package) has no version either, so it may
  be any version of any package and `vex` attests nothing that lock wires. One whose
  `package.json` names a package but no version may be any version of that package. An
  empty `name`, or one no npm package can carry (`"../x"`, `" left-pad"`), names no
  package, and an empty or non-semver `version` (`""`, `"v1.3.0"`) names no version, for
  every copy whose `package.json` is read (#1598). A
  `portal:` to a directory with no `package.json` (a `.gitkeep` placeholder a fetch step
  fills) is unknown too, since yarn refuses to install a portal without one; only a
  `link:` to a non-empty directory with no `package.json` is not a package copy. Use a
  relative path to let the copy be read. Hosted mode still pins the
  registry entry and names the copy (`redirect_copy_unpatched`, unless a yarn classic
  skip warning already names it); vendored mode still wires the registry entry and names
  it (`vendor_copy_unpatched` for berry; the yarn classic codes below for classic); and
  `vex` never attests the package from that lock while the copy is there. When the
  package is installed only through such copies, vendoring refuses with
  `vendor_lock_entry_not_rewritable` naming them, since `yarn install` can't help.
- **yarn classic and yarn 2+** — installing with yarn 2+ (berry) migrates a classic (v1)
  `yarn.lock` and re-resolves every entry from the registry, dropping hosted pins and
  vendored wiring alike, so the packages install unpatched. A run that leaves such a pin
  warns (`redirect_yarn_classic_berry_migration_risk` / `yarn_classic_berry_migration_risk`)
  unless `package.json` pins yarn classic through `"packageManager": "yarn@1…"`.
- **yarn classic workspaces, vendored** — vendored mode wires
  `resolved "file:./.socket/vendor/…"`, relative to the workspace root. Yarn 1 looks a
  relative `file:` tarball up from the directory it runs in, so on a cold yarn cache
  `yarn install`, `yarn add` or `yarn workspace <name> …` run from a member directory
  fails ("Tarball is not in network and can not be located in cache"), whether or not the
  member depends on the patched package (yarn 1.7.0, 1.10.1 and 1.22.22; no relative
  spelling installs from both). Installs from the workspace root work, as does
  `yarn install --cwd <workspace root>` run from a member directory, and either warms the
  cache for later member-directory commands. Vendoring adds nothing to the members to
  change this: yarn fetches the whole workspace from any member, so a tarball copy would
  be needed in every one of them. A vendored run in such a project warns
  `yarn_classic_workspace_member_install_risk`; hosted mode, which pins an absolute URL,
  is not affected.
- **yarn classic workspace members with their own lock** — yarn 1 installs a
  `package.json` workspace member from the workspace root and never reads a classic
  `yarn.lock` inside the member (one is typically left behind when a package that was
  locked alone moves into the monorepo), whether or not the root holds a lock yet. A
  hosted or vendored run from such a member is refused
  (`redirect_workspace_lockfile_elsewhere`, `vendor_lockfile_missing`) and names the
  workspace root to run from; nothing is written. `vex` reads the member's lock as
  absent, and a scan of the root counts the member's `node_modules` as the root's own
  install. A project that an earlier release vendored from the member is undone there
  with `vendor --revert`, `rollback` or `remove`. Vendored mode refuses only where no
  yarn install reads the lock. It still vendors a lock that yarn started in the
  directory itself may install from: a directory with a `workspaces` field of its
  own, one below a root whose `yarn.lock` is a berry lock, and one the root lists
  through anything but a plain pattern of names and `*` (yarn 1's lookup from inside a
  directory honors a `!` pattern and does not match a pattern spelled with a leading
  `./` or a trailing `/`; yarn 1.22.22). Inside a git checkout a `package.json` above
  the repository root is never read, so a classic lock below one is refused as it is in
  hosted mode, unless the directory has `workspaces` of its own.
- **yarn classic git dependencies** — yarn 1 fetches a git pattern (`git+https:`,
  `git+ssh:`, `git:`, `ssh:`, a `….git` url, or a bare `https://github.com/<owner>/<repo>`)
  with git, using the lock entry's `resolved` as the remote, so a rewritten `resolved`
  breaks every install. Hosted and vendored modes leave such an entry untouched
  (`redirect_yarn_classic_git_skipped` / `vendor_yarn_classic_git_entry_skipped`) and
  that copy stays unpatched; `vex` never attests the package from that lock while the
  git copy is there, and rollback refuses a hosted pin an older release wrote on one.
- **yarn classic non-registry tarballs** — a `file:` tarball (`left-pad@file:./x.tgz`),
  a URL (`left-pad@https://host/fork.tgz`) or a hosted-git shorthand (`owner/repo`,
  `github:owner/repo`, which yarn locks to a GitHub codeload tarball) is the project's
  own artifact, not the registry package the patch is built for. Hosted and vendored
  modes both pin to Socket's build of the registry package, so they leave such an
  entry untouched (`redirect_yarn_classic_non_registry_entry_skipped` /
  `vendor_yarn_classic_non_registry_entry_skipped`) and that copy stays unpatched;
  rollback refuses a hosted pin an older release wrote on one, since its original
  `resolved` was never recorded. Such a copy an older release already pinned installs
  Socket's build, not an unpatched one: a hosted re-run names it
  (`redirect_yarn_classic_non_registry_legacy_pin`, restore `yarn.lock` from version
  control to undo it), and a vendored re-run keeps the existing wiring in sync and names
  it (`vendor_yarn_classic_non_registry_legacy_wiring`, undone by `vendor --revert`).
- **yarn classic entries with no `resolved`** — a registry entry with no `resolved`
  line is a stale lock with no tarball to repoint; `yarn install` re-locks it from the
  registry. Hosted mode leaves it untouched and names it
  (`redirect_yarn_classic_unresolved_entry_skipped`); vendored mode skips it
  (`vendor_link_entry_skipped`).
- **yarn classic `file:` directory dependencies** — yarn 1 copies a `file:` directory
  (an entry with no `resolved` tarball) into `node_modules`, so no lock rewrite reaches
  that copy. Hosted and vendored modes leave the entry untouched
  (`redirect_yarn_classic_directory_skipped` / `vendor_link_entry_skipped`, naming it) and
  that copy stays unpatched; `vex` never attests the package from that lock while the
  copy is there. This holds whatever dependency name the project gives the copy: yarn 1
  locks `"lp2": "file:./lpdir"` as `lp2@file:./lpdir`, so which package it is comes from
  the directory's `package.json` (or a `file:` tarball's manifest, or a registry tarball
  URL's path; hosted scans name a URL copy with
  `redirect_yarn_classic_non_registry_entry_skipped` and a `file:` tarball copy with
  `redirect_copy_unpatched`, and vendored scans name either with
  `vendor_yarn_classic_non_registry_entry_skipped`). A git copy under another name
  records no package name in the lock and is not detected. When every entry of the package is such a copy (git, `file:` directory,
  non-registry tarball or `link:`), vendoring refuses with `vendor_lock_entry_not_rewritable` naming them,
  since `yarn install` can't help.
- **yarn classic bundled copies** — yarn 1 unpacks a package's `bundleDependencies`
  from its tarball into the package's own `node_modules` and `yarn.lock` records
  nothing about them (#758), so no pin or vendored wiring reaches such a copy. When
  `yarn.lock` holds a Socket wiring, the installed `node_modules` is read for them:
  hosted scans name a bundled copy of the patched `name@version` with
  `redirect_copy_unpatched`, vendored scans with `vendor_bundled_instance_skipped`, and
  `vex` attests nothing for the package while the copy is installed. A lock-only `vex`
  (no `node_modules`) can't see the copy.
- **bun** — text `bun.lock` lockfileVersion 0 to 3: 0 is the `--save-text-lockfile`
  opt-in lock of Bun 1.1.39–1.1.45, 1 the 1.2–1.3 default, 2 the 1.4+ default, and 3 what
  Bun 1.4+ writes when `package.json` has a nested override or a yarn-style path
  resolution (only the lock's head differs); all four
  emit one `packages` grammar, so registry entries rewrite identically. Any other or
  missing version, or a `packages` section outside bun's single-line grammar, is refused
  `redirect_bun_lock_unsupported` (a newer version means "update socket-patch" — re-locking
  would reproduce it). A version-0 lock holding `workspace:` packages is refused
  `redirect_bun_workspace_unsupported`: frozen installs of that grammar cannot keep the
  hosted tuple; delete `bun.lock` and re-lock with Bun ≥ 1.2 (which writes lockfileVersion
  1, accepted) — a plain in-place `bun install` bumps the version only when a workspace
  depends on another workspace (root → member), otherwise Bun 1.2.0 keeps version 0 and
  1.2.23+ fail to resolve. Version-1 and version-2 workspace locks (nested versions included)
  are rewritten. Binary `bun.lockb` files are read and patched natively in
  hosted and vendored modes, including lockfile-only discovery. The CLI updates
  package resolutions, integrity records and Bun's metadata hash without spawning
  Bun or creating a text lock. Text `bun.lock` takes precedence when both exist;
  malformed binary locks fail closed before patching. Hosted → vendored and
  vendored → hosted conversions both work
  in place (mode takeover) — on a lock the vendored backend refuses (a pre-version-2
  `workspace:` lock) `vendor` reports the refusal before the upstream restore and leaves the
  purl hosted-patched — and `rollback <purl>` / `remove <purl>` restore one of several
  hosted bun packages to its upstream registry entry. A hosted `bun.lockb` entry is not
  rolled back (v5.0 keeps no hosted ledger, and a rebuilt binary record is not byte-exact
  for every lock): rollback and remove refuse it with the `git checkout -- bun.lockb`
  remedy (then `bun install --force`: a plain install keeps the patched copy), while the hosted → vendored takeover rebuilds its npm registry record natively
  and vendors over it. Each restore reads the package's version document from the
  registry Bun resolves it against (`.npmrc` / `bunfig.toml` scope and default
  registries, `BUN_CONFIG_REGISTRY` / `NPM_CONFIG_REGISTRY`), read from the project's
  files and the user's own: `$XDG_CONFIG_HOME/.npmrc` or `~/.npmrc`, and the global
  `$XDG_CONFIG_HOME/.bunfig.toml` or `~/.bunfig.toml` (#1276). Bun ≥ 1.4 takes a bunfig
  key over an `.npmrc` one and Bun ≤ 1.3 the reverse, so when they disagree on a package
  of a lockfileVersion-0/1 `bun.lock` or a `bun.lockb` (either Bun may install it) the
  restore refuses that pin with the checkout remedy. It sends the credentials
  those settings give it — a bunfig `token` or `username` / `password` (`$VAR`
  expanded only for `NPM_TOKEN`, `NODE_AUTH_TOKEN` and `BUN_AUTH_TOKEN` in the project's
  files, any variable in the user's own; any other
  variable expands to nothing, so a project's config cannot send other secrets; in a
  registry URL only its `user:password@` part expands, which is sent as the
  `Authorization` header and never printed or written into the lock), else the `.npmrc` `//host/path/:_authToken` / `_auth` / `username` +
  `_password` covering the registry URL (`BUN_CONFIG_TOKEN` is not read); a registry
  that still cannot be read falls back to the default registry's document with an
  `upstream_registry_fallback` warning. Bun's hoisted linker keeps an installed copy whose lock entry
  returns to the registry record (a plain `bun install` reports no changes), so after
  `rollback`, `remove` or `vendor --revert` the patched bytes stay in `node_modules` until
  `bun install --force` (or deleting `node_modules`); `redirect_bun_reinstall_required` /
  `vendor_bun_reinstall_required` say so whenever such a copy may be installed.
  Bun verifies the sha512 of URL and local-tarball tuples only from 1.3.10 (registry
  tuples from 1.2.0), so on 1.1.39–1.3.9 a hosted or vendored rewrite removes digest
  enforcement for the patched package. Every boundary here is measured against real
  Bun releases — see [Bun compatibility](testing/bun-compatibility.md).

  Four things to know when a Bun project is patched in hosted or vendored mode
  (details and measurements on the compatibility page):

  - **`bun update` removes the patch.** A bare `bun update`, or `bun update <patched
    package>`, re-resolves the entry from the registry and writes the registry tuple
    back, with exit 0 and no warning, even when the version does not change. Every other
    everyday command keeps the pin: `bun install` (plain, `--force`, `--frozen-lockfile`,
    `--production`), `bun ci`, and `bun add` / `bun remove` / `bun update` of *other*
    packages. Run `socket-patch scan` again after a `bun update`. In vendored mode
    `socket-patch vendor --check` exits 1 when a committed patch is no longer wired, so a
    CI step catches it; hosted mode keeps no record to compare against, so there the
    lockfile diff is the only signal.
  - **Packages with install scripts on Bun's default trusted list** (`sqlite3`,
    `better-sqlite3`, `sharp`, `esbuild`, …) are patched only when `package.json` declares
    `trustedDependencies`. Bun 1.3.5+ trusts a default-listed package only while it
    resolves from the npm registry, so pointing it at a patched tarball would make
    `bun install` skip its install script and exit 0. Such a package is left on the
    registry with `redirect_bun_default_trust_skipped` (vendored:
    `vendor_bun_default_trust_refused`); add it to `trustedDependencies` and re-run, or
    use agent mode.
  - **Copies bundled inside another package's tarball are not patched.** A dependency
    that ships its own dependencies (`npm` does, so anything that depends on `npm`, such
    as `semantic-release`, has a few hundred) is unpacked from that tarball, whatever the
    lock says. Those copies are reported (`redirect_bun_bundled_instance_skipped`,
    `vendor_bundled_instance_skipped`) and never attested by `vex`; agent mode patches
    them where they are installed.
  - **A hosted or vendored package disappears from `bun audit` and `bun outdated`.** Bun
    checks registry resolutions only, so it stops reporting the package at all, including
    advisories the applied patch does not fix. `socket-patch scan` counts those on the
    package's row (`2 unpatched`) and names them under `--verbose`.

  In vendored mode the patched tarballs are files in the repository, so a build that
  copies only `package.json` and `bun.lock` before `bun install` (a common Dockerfile
  layer) fails with `ENOENT extracting tarball`: copy `.socket/vendor/` (and, for a
  binary-lock workspace, each member's `.socket/vendor/`) in the same step.
- **vlt** — `vlt-lock.json` default-registry nodes of the patched `name@version` keep
  their DepID and get the patched sha512 in slot [2] and the hosted URL in slot [3]; see
  [vlt notes](#npm-vlt-notes).

## npm: which `node_modules` trees are crawled

A local scan collects the project root's `node_modules` and every
`node_modules` found in the directories below it (workspace members, nested
projects), at any depth. The walk does not descend into symlinked
directories, hidden directories (`.git`, `.cache`, ...), `node_modules`
itself (packages are read from it, not searched for workspaces), or
directories named `dist`, `build`, `coverage`, `tmp`, `temp`, `__pycache__`
or `vendor`, except that a workspace member the root `package.json`
`workspaces` field declares (a directory holding a `package.json` that any
of npm, yarn or Bun reads the patterns as listing, such as `packages/build`,
`vendor/lib`, or a GitHub Action kept at `.github/actions/<name>`) still has
its own `node_modules` crawled. A hidden directory counts only where a
pattern spells its dot (`.github/actions/*`, `.config/tool`); a wildcard
alone never reaches one. npm, yarn and
Bun install a member's unhoistable dependencies there from the root lock.
It also prunes every directory that carries a
[Cache Directory Tagging](https://bford.info/cachedir/) `CACHEDIR.TAG` file
beginning with the standard signature — a cargo `target/`, and caches of
other tools that follow the convention: neither that directory's own
`node_modules` nor anything below it is crawled. The scan root is always
crawled, even when it is tagged itself. A `CACHEDIR.TAG` that lacks the
signature, is a directory or is a symlink prunes nothing.

Agent and report-only scans patch every crawled copy in place. Hosted and
vendored scans rewire only the scan root's lockfiles, so a patched package
that only a nested, independent npm project installs (a directory below
the root with its own lockfile, such as `tools/x/` holding
`package-lock.json`, that is not a workspace member installed from the
root's lock; or one with a `package.json` and `node_modules` installed
without a lockfile, such as under `package-lock=false`, that no workspace
lists) is left alone with a `nested_project_skipped` warning. The
warning names the project directory; pass it as a PATH
(`socket-patch scan --mode vendored tools/x`) to patch that project. A
project without a lockfile needs one first (`npm install
--package-lock` there), or can be patched in place with
`socket-patch scan --mode agent tools/x`.

Inside each `node_modules`, the package stores of isolated layouts are
walked too, since they are the only home of transitive dependencies:
pnpm's virtual store (`node_modules/.pnpm`, pnpm <= 3's
`node_modules/.registry.*`, or the directory a `virtualStoreDir` setting
moved it to, as recorded in `node_modules/.modules.yaml`), vlt's
`node_modules/.vlt`, Bun's isolated-linker store `node_modules/.bun`,
Deno's isolated `nodeModulesDir` store `node_modules/.deno`, and
`node_modules/.store`, written by npm's `install-strategy=linked` and by
Yarn 4's pnpm linker (where each entry's `package/` dir is the copy), or
the folder a Yarn `pnpmStoreFolder` setting moved that store to (from the
nearest `.yarnrc.yml` that sets it, the home `.yarnrc.yml`, or
`YARN_PNPM_STORE_FOLDER`, while the active linker is `pnpm`).
pnpm 7–12 keep the entry of a removed or upgraded-away package for a
while after `pnpm remove` or an upgrade (pnpm 7–11 for up to 7 days, pnpm
12 until `pnpm prune`). Scans skip such an entry when the current
lockfile pnpm writes in the store (`node_modules/.pnpm/lock.yaml`) no
longer lists its package, so a vendored scan does not fail on a package
the install dropped. `rollback` still reaches it.

pnpm keeps an entry the same way when an install takes a package from
another source under the same name and version. The `pnpm install` that a
scan asks for, run over an existing `node_modules`, links the project to a
new entry: `node_modules/.pnpm/<name>@socket-<id>+<version>` after a
hosted scan that routes the release through the registry of its patch
(pnpm 11.20 and later), `<name>@file+…` after a vendored scan (`file+…`
on pnpm 8 and earlier). The upstream `<name>@<version>` entry stays in the
store with nothing linking to it. `vex` and `apply --check` judge the
copies the install loads, so they leave that entry out, as they leave out
an unlinked entry of Bun's store, which Bun never prunes.

For pnpm the rule is narrow:

- It applies to a package version only when its copies sit in two or more
  entries of one store and do not hold the same bytes in each, which is
  what such an install leaves. A version that sits in one entry is judged
  as before, whether or not anything links it (a removed package, an
  upgraded-away version). So are copies that hold the same bytes, file
  for file, as the peer variants of a package do: leaving one of them out
  would change no verdict. The project is not read for either. Copies of
  more than 64 MB or 50,000 files are not compared, and count as holding
  other bytes.
- For a version in two entries, every symbolic link below one directory
  is read: the scanned directory, or the project that holds the store's
  `node_modules` when the scan started inside it (a run from a workspace
  member reads the whole project). On Windows a junction is read as
  well: pnpm links a directory with a symbolic link where it may make
  one, and with a junction where it may not. No directory is skipped by
  name, so a link in `vendor/`, `dist/`, a hidden directory, a package's
  own `node_modules` or a directory that left the workspace counts.
  Nothing above that directory is read for its own sake: pnpm writes no
  link there into a store below it.
- A link to a directory outside that directory is followed, since node
  loads what is behind it from where it really is. The directory is read
  the same way, and so is each `node_modules` in a directory above it (a
  member that left the workspace keeps the links pnpm wrote for it). So
  a `link:` dependency on another checkout and the `bazel-*` links into
  Bazel's output tree are read. A directory is read once, however many
  links lead into it. The home directory and what lies above it are not
  read. A directory above the project is read only this way: when a
  link leads to it, or its `node_modules` sits above what a link leads
  to. Only links are read there, as in the project: a path out of such
  a directory that a file spells out (`require('../util')`) is not. On
  Windows such a link is not followed, and keeps every entry (below).
- An entry is judged when a link that sits outside the store's entries
  resolves into it (into its package, a file of it, or the entry itself),
  or when a link inside a judged entry does. The store's hoist directory,
  `node_modules/.pnpm/node_modules`, is outside the entries. The entries
  left out are those that only other left-out entries link.
- An entry is left out only beside a judged entry of the same version.
  When none of a version's entries is linked, all of them are judged as
  before.

Entries that only link each other do occur. When the patched package is a
peer dependency of another package, a hosted scan gives the dependent a new entry as well
(`<dependent>_<name>@socket-<id>+<version>`), and the dependent's old
entry keeps its link to the old `<name>@<version>` entry (measured on pnpm
11.29.0 and 12.25.1). Nothing outside the two links either, so both are
left out. A vendored scan keeps the dependent's entry and points its link
at the new one.

A copy in a judged entry is always hashed, whatever the entry is named: an
unpatched one still omits the patch (`not_applied`) or warns
(`vendored_tree_out_of_sync`). So is a copy that sits in the store but in
none of its entries (a package that is a real directory of the hoist
directory).

Only links are read. A file that spells out the path of a store entry is
not, and neither is `NODE_PATH`. pnpm writes such a path into the
launchers of a package's commands (`node_modules/.bin`), and the install
that changes the entry rewrites them: after it, no file outside the
left-out entries names one of them (measured on pnpm 11.29.0 and 12.25.1,
hosted and vendored, for a patched package that ships a command and has a
dependent).

Wherever a link into an entry may have gone unread, every entry is
judged, as before:

- when the scanned directory neither holds the store's project nor lies
  inside it: a `--global` run, or a `node_modules` that is a link to
  another checkout's (a git worktree that shares an install);
- when the project that holds the store lies above the git checkout the
  run started in, or above the scanned directory at or above the home
  directory: a project run reads no project file outside its checkout,
  nor the home directory or above when the run started below it;
- when the install record (`.modules.yaml`) is missing or unreadable, or
  records `node-linker=hoisted` or `pnp`, `shamefully-hoist`
  (a `publicHoistPattern` of `*`), a store layout other than the one pnpm
  6 to 12 write, or another virtual store (`virtualStoreDir`);
- when the lockfile pnpm writes in the store
  (`node_modules/.pnpm/lock.yaml`) is missing or unreadable,
  `pnpm-lock.yaml` is unreadable, or either one does not list its
  importers the way pnpm writes them (a merge conflict left in the file,
  for one);
- when an importer that either lockfile names is not a directory inside
  the workspace's root: one outside it (`../shared`, an absolute path, a
  link that leads out), one that is not on disk (a checkout of part of a
  workspace), or a file. pnpm links each importer's dependencies below
  the importer, so such links would not be read. The root is the
  directory that holds the store's `node_modules`. Under a `modulesDir`
  of more than one level it is the nearest directory above that one
  whose `modulesDir` setting (`pnpm-workspace.yaml`, or `modules-dir` in
  `.npmrc`) names the store's `node_modules`: pnpm 10.12 and later put
  the store in `<modulesDir>/.pnpm` and each member's links in
  `<member>/<modulesDir>`. Where the setting comes from somewhere the
  project's files do not show, the root is not known;
- when a directory that is read (below the scanned one, or behind a
  link that leads out of it), the type of one of its children or the
  target of a link cannot be read, or all that is read comes to more
  than 500,000 directories and links. A link that leads nowhere is left
  out: its target is not there, it loops, or its path passes through a
  file. On Windows a link into a drive that is not there, or to a
  network path that cannot be reached, is not such a link: the drive may
  be there for another session, so what it leads to cannot be told;
- when a link leads to the home directory or to a directory above it;
- on Windows, when a link leads to a directory outside the one that is
  read: what lies behind it is not read there;
- when a link leads to a file outside what is read and a directory above
  that file holds a `node_modules`: what the file loads by paths of its
  own is not read. The home directory and what lies above it are not
  looked at for this, so a link to an interpreter under the home
  directory (a virtualenv's `python`) and a stray `~/node_modules`
  change nothing;
- when a link resolves to the store itself, or into it by a path that
  names none of its entries: the store's own path spelled another way (macOS reaches a
  volume under `/System/Volumes/Data` as well, and a file system that
  folds case need not give one spelling back), or a child of the store
  that is not one of the entries it lists (a name in another case, on a
  file system that folds case);
- when no link resolves into any entry at all.

In such a layout the leftover entry reads as an unpatched copy until it is
gone. `pnpm prune` removes it (measured on pnpm 11.29.0 and 12.25.1), and
an install into a clean `node_modules` never writes it.

`rollback` and `remove` restore an unlinked entry too: a later install
that resolves back to it links it as it is.

A recorded virtual store outside the project is not
listed: other projects on the machine load the same files, so patching it
in place would patch them as well. For pnpm's global virtual store
(`virtualStoreType: global` by default on pnpm 13, previously
`enableGlobalVirtualStore`), only the entries this project reaches under
`<store>/v<N>/links` are walked. The walk follows the project's
`node_modules/<dep>` links into the store and each entry's dependency
links to other entries. A workspace member's `node_modules` has no
`.modules.yaml` of its own (pnpm writes it only at the workspace root), so
the root's record is used, and the member's own links seed the walk.
Agent-mode `apply` and `rollback` refuse to write through these shared
links. For a project-local install with pnpm 13, set `virtualStoreType: project`
in `pnpm-workspace.yaml` and reinstall. Hosted and vendored lockfile edits
work with either layout. Bun's global
store (`[install] globalStore = true` in `bunfig.toml`, or
`BUN_INSTALL_GLOBAL_STORE=1`, Bun 1.3.14 and later) is handled the same
way: each `node_modules/.bun/<entry>` is then a link into
`<cache>/links/<entry>-<hash>` in Bun's install cache, and those linked
entries are walked (so `vex` checks their bytes) but refused by agent-mode
`apply` and `rollback`. PDM's symlink install
cache gets the same treatment: with `install.cache` and
`cache_method = symlink` (PDM 2.0–2.12), `site-packages/<pkg>` links into
`<cache>/packages/<wheel>/lib`, and that package is refused too. The error
names the store and how to get a private copy (disable the global virtual
store or Bun's `globalStore`, or `pdm config install.cache_method
hardlink`, then reinstall), or
use hosted or vendored mode.

Agent-mode `apply` and `rollback` also fail, dry run included, on a
`node_modules/<dep>` (or `node_modules/@scope/<dep>`) link whose real path
is outside every `node_modules` tree. Package managers link that way only
to first-party source: an npm, Yarn, pnpm or Bun workspace member, a
`file:` or `link:` directory dependency, or an `npm link` target. That
source is not an installed copy of the registry package, and no reinstall
restores it, so it is never overwritten. Patch it directly instead (vendored
mode refuses it the same way, with `vendor_workspace_member`; when an npm lock
also holds a registry copy of the same `name@version`, that copy is still
vendored and the local source is skipped with `vendor_workspace_member_skipped`).
Links into a store inside a `node_modules` tree, including a workspace member's link
into the root `node_modules/.pnpm`, are patched as usual. So are links into
Yarn's pnpm-linker store relocated outside `node_modules`, but only for an
active Yarn pnpm install (a `yarn.lock`, and `nodeLinker: pnpm` with a
`pnpmStoreFolder`, each read from the environment, the nearest
`.yarnrc.yml` that sets it, or the home `.yarnrc.yml`, as Yarn reads
them), only to the
`<store>/<entry>/package` directory of a package Yarn installs as a copy
(`npm:`, peer-instantiated `virtual:`, a `file:` tarball, `patch:`, a URL or
git; never `workspace:`, `portal:` or `link:`), and only when that store
does not contain the project.

The same rule covers every ecosystem, as a containment check rather than a
list of known stores: agent-mode `apply` and `rollback` refuse, dry run
included, any directory they would write into that resolves outside the
install tree it was found in. Each directory a patch writes into must
resolve inside the package directory (a `flit install --symlink` package
linked from `site-packages` into its source is refused), and a Composer
package must resolve inside its vendor dir: a Composer path repository
symlinks `vendor/<ns>/<name>` to your own source by default, and that
source is patched directly, or installed as a copy with the repository's
`symlink` option set to `false`. A package that a package manager links into
`site-packages` from its own prefix (Homebrew links formula Python packages
in from the Cellar, Nix from the store) resolves outside the install tree
too and is refused the same way; install it into a virtualenv to patch it.
`rollback` refuses the same directories: a file an older socket-patch
patched in place there is restored from that source's version control.

Every command that looks for installed npm copies walks these same trees, not
only `scan`. A package installed only under a pruned directory is therefore
"not installed" to `scan --prune` / `--sync`, which garbage-collect its
manifest entry and blobs unless a lockfile still resolves it, and `apply`,
`rollback`, `remove`, `repair`, `vendor` and `vex` do not find that copy:
`remove` drops the manifest entry but leaves the copy's patched files in
place.

## npm: Rush monorepos

A Rush repo has no root `package.json`/lockfile pair — its pnpm source-of-truth locks
live at `common/config/rush/pnpm-lock.yaml` (plus one per subspace under
`common/config/subspaces/<name>/`).

- **Hosted** ✅ — `scan --mode hosted` discovers and repoints those locks in place
  (subspaces included). On pnpm >=11 the install needs extra Rush settings (below).
- **Agent** ✅ — works through the generated project symlink farm.
- **Vendored** ✅ — on lockfileVersion 9.0 with pnpm workspaces
  (`useWorkspaces: true`), subspaces included. Run it from the folder that holds
  `rush.json`. It edits project `package.json` files for direct dependencies (below).

Rush 5.182.1 fails to read project dependencies after generating a v13 lock
with pnpm 13.0.0-alpha.0. Keep Rush repositories on lockfileVersion 9.0.
For vendoring, keep the default resource integrity. Rush's generated
overrides cannot authorize a local dependency when pnpm checks tar hashes.

### Vendored mode in a Rush repo

`rush install` copies each lock into `common/temp` (a subspace's into
`common/temp/<name>`) and runs pnpm there, so the lock spells the vendored tarball
relative to that folder (`file:../../.socket/vendor/npm/<uuid>/…`). Vendoring commits the
tarball and edits three kinds of file:

- **The Rush lock(s) that install the package.** The entry is rekeyed to the tarball, the
  same fragments as in a plain pnpm project.
- **`pnpm-config.json`** (the subspace's own, else `common/config/rush/`). Each package
  that depends on the patched one gets a `globalOverrides` entry,
  `"<parent>@<version>><name>@<version>"`. Rush hands these to pnpm, so the patch survives
  `rush update` and `rush update --full`. Every lock that reads the same config gets the
  entry in its `overrides:` too, as Rush itself writes it.
- **The `package.json` of every project that lists the package itself.** Its spec becomes
  `file:<path to the tarball from that project>`.

That last edit is specific to Rush. `rush install` compares each project's `package.json`
with the lockfile and fails when they differ, so a direct dependency cannot be redirected by
an override alone, the way it is in a plain pnpm project. The run names the files it edited
(`vendor_rush_package_json_edited`), and `vendor --revert` puts the registry versions back.
Things to know:

- **Published projects.** A project the repo publishes (`shouldPublish` or a version policy
  in `rush.json`) would publish the `file:` spec, which its consumers cannot install. The
  warning names such projects: depend on a fixed release there.
- **`ensureConsistentVersions`.** A `file:` spec is relative to each project's folder, so
  projects at different folder depths get different spellings, which that policy rejects.
  Vendoring refuses this case (`vendor_rush_inconsistent_versions`) and writes nothing. List
  the specs it names under `allowedAlternativeVersions` in `common-versions.json` and run it
  again. A `preferredVersions` entry for the package counts as one more spec.
- **Peer dependencies.** A project that lists the package under `peerDependencies` gets it
  installed by pnpm and locked under `dependencies`, with or without a `devDependencies`
  spec beside it. The project has no spec vendoring can move, so the package is refused
  (`vendor_rush_project_manifest`). Hosted mode covers it.
- **Subspaces that share a `pnpm-config.json`.** The overrides go to every lock that reads
  the config. When another of those locks resolves the package to a different release for
  the same dependent, pnpm would move it to the vendored release the next time it resolves,
  so vendoring refuses (`vendor_rush_unsupported`). Give one subspace its own
  `pnpm-config.json`.
- **`extends` in `pnpm-config.json`.** Rush replaces an inherited `globalOverrides` table
  with the one the extending file declares. Vendoring writes only into a table the file
  already has, and refuses otherwise (`vendor_rush_unsupported`): add the table, holding the
  entries the file inherits.
- **New dependents.** A project or package that starts depending on the patched version
  later installs the registry copy until `socket-patch scan --mode vendored` runs again.
  Installs keep working in the meantime, and `vex` and `vendor --check` report the
  unpatched copy.

- **Build scripts.** A decision in `pnpm-config.json` that lets the package run (or
  forbids) its install scripts by name (`globalOnlyBuiltDependencies`,
  `globalNeverBuiltDependencies`, `globalAllowBuilds`) stops matching once the package
  installs from the tarball. Vendoring does not carry it over; the
  `vendor_pnpm_build_approval_lost` warning names the id to add.

With `preventManualShrinkwrapChanges` on, run `rush update` once after vendoring. It refreshes
the lock hash in `repo-state.json` and changes nothing else (`vendor_rush_repo_state_stale`).
The same holds for a repo with injected workspace dependencies when a project behind one of
them got its spec edited: Rush hashes those `package.json` files in `repo-state.json` too.

`vendor --revert` refuses (`vendor_lock_still_wired_revert_blocked`) while a Rush lock the vendoring never wrote,
such as a subspace added since, still installs the tarball.

Not wired, and refused before anything is written: a Rush repo that installs with npm or
yarn, one with no pnpm lock yet, installs without pnpm workspaces (`vendor_rush_unsupported`),
and pnpm 8 or older locks (`vendor_lockfile_version_unsupported`). Hosted mode covers those.
Each wired shape is what Rush 5.182.1 itself writes, byte for byte, on pnpm 9.15.9, 10.34.9,
11.28.12 and 12.21.0.

### Hosted mode in a Rush repo

Editing a Rush lock outside `rush update` desyncs the `pnpmShrinkwrapHash` in
`common/config/rush/repo-state.json` (with subspaces enabled, in the
`common/config/subspaces/<name>/repo-state.json` beside each subspace lock), so when `preventManualShrinkwrapChanges` is enabled
`rush install` fails until `rush update` refreshes it (a `redirect_rush_repo_state_stale`
warning flags this; the redirect survives the refresh — pnpm keeps locked resolutions for
unchanged specifiers).

On pnpm >=11 a repointed lock does not install under Rush's default flow: `rush install`
either fails (`ERR_PNPM_TARBALL_URL_MISMATCH` /
`ERR_PNPM_LOCKFILE_RESOLUTION_VERIFICATION`) or, on pnpm 11 and on pnpm 12 with subspaces, exits 0 after silently
re-resolving the patched entries to the upstream registry. Rush runs pnpm in `common/temp`
with a `pnpm-workspace.yaml` it generates. The repo-root `trustLockfile` setting and the
`--trust-lockfile` flag do not reach Rush. Hosted mode writes no registry route or trust
setting for the Rush locks. The `redirect_pnpm_trust_lockfile` warning gives these steps
(verified with Rush 5.180.0 and 5.182.1).

1. On pnpm 11 and on pnpm 12 with subspaces, set `"usePnpmFrozenLockfileForRushInstall": true` in
   `common/config/rush/experiments.json`, so `rush install` stops passing
   `--no-prefer-frozen-lockfile`.
2. Run `rush purge` so a warm store or old `node_modules` can't serve upstream files.
3. On pnpm 11 and later, install with `pnpm_config_trust_lockfile=true rush install` (set the
   variable in CI too). On pnpm 10 and earlier, use `rush install`.
4. Verify the installed files with `socket-patch vex`.

Avoid `rush update --full`. Rebuilding the lock discards the hosted patches.

## npm: vlt notes

[vlt](https://www.vlt.sh) is supported in agent and hosted mode on every release from
0.0.0-1 to 1.10.0, and in vendored mode from 0.0.0-19 (the first release whose lock has a
`lockfileVersion`; older locks are refused with `vendor_lockfile_version_unsupported`),
excluding the broken and never-published releases listed in
[vlt compatibility](testing/vlt-compatibility.md#releases). vlt's lock is
`vlt-lock.json`; its installed tree is `node_modules/.vlt/<DepID>/node_modules/<name>`
plus the hidden lock `node_modules/.vlt-lock.json`, which vlt trusts as the installed
graph. From 1.2.0 vlt also keeps a machine-wide content store (`store-linker`, hardlinked
on Linux by default).

**Eras.** The lock format and the DepID grammar changed several times, and every mode
reads all of them:

| Era | Releases | `lockfileVersion` | DepIDs |
|---|---|---|---|
| A0 | 0.0.0-1, 0.0.0-11 … 0.0.0-18 | absent | legacy `·`/`§` (`··name@ver`) |
| A | 0.0.0-19 … 1.0.0-rc.8 | `0` | legacy, default registry `''` |
| B | 1.0.0-rc.9 … rc.14 | `0` | legacy, default registry `npm` |
| C | rc.15 … rc.32 | `1` | tilde (`~npm~name@ver`), 3-tuples |
| D | rc.33 … 1.0.7 | `1` | tilde, the registry URL in slot [3] |
| E | 1.0.8 … 1.1.1 | `1` | tilde, hashed peer extras (`~peer.<hex>`) |
| F | 1.2.0 … 1.10.0 | `1` | as E, plus the global store |

A lock socket-patch cannot read exactly as vlt does (a UTF-8 BOM, another
`lockfileVersion`, a `nodes` section outside vlt's one-node-per-line layout) is refused:
`redirect_vlt_lock_unsupported` (hosted) or `vendor_lockfile_version_unsupported`
(vendored). Agent mode never needs the lock. The refusal names what to do about that
lock. A formatter such as Prettier re-flows the `nodes` tuples: run `vlt ci` (or delete
`node_modules` and run `vlt install`) to have vlt write the lock again, and keep
formatters away from `vlt-lock.json`. From vlt 0.0.0-19 a plain `vlt install` over an
installed `node_modules` leaves such a lock as it is. vlt cannot read a lock with a
byte-order mark either, so save the file without it. A lock that is not a JSON object, or
whose `lockfileVersion` no vlt release writes, is restored from version control.

**Hosted: the slot rewrite.** Only nodes on vlt's default registry (the `''` / `npm`
segment, or a URL segment equal to the lock's scalar `registry`) are redirected, every
peer and modifier variant of the `name@version` included. Instances under a named alias,
a scoped registry or jsr stay untouched (`redirect_vlt_custom_registry_skipped`) and keep
the run's `--vex` from attesting the package. `options` is never edited: vlt fails `vlt
ci` on any change there. vlt hashes the raw response body against the pinned sha512, so
the patch server sends artifacts unencoded (`Cache-Control: no-transform`); the scan
itself never downloads them.

**Hosted: which lock confirms.** vlt drives a project when its install state
(`node_modules/.vlt-lock.json` or `node_modules/.vlt/`) is present or no other npm-family
lock is. Then only `vlt-lock.json` can confirm a redirect. If socket-patch refuses a
patch for this lock, it cannot confirm that patch through a sibling lock.
If two patches target the same release with different URLs or integrity hashes,
the last accepted pin in request order wins. A patch that loses on another
release cannot displace an independent pin here. If the request order gives
competing patches priority on different releases and neither can be applied
in full, the rewriter refuses the conflicting patches together.
`redirect_vlt_unsupported_lock_key` reports the superseded patch and shows canonical
patch IDs when available. Each changed node gets one edit from its original entry to
the final pin. Repeating the same requests leaves an already matching lock untouched.

When sending several grants for one patch ID and release, put the current URL last.
The rewriter uses request order because it has no timestamp to compare. Different
releases can have different digests. If any grant lacks a sha512 digest or the digests
for the same ID and release disagree, socket-patch skips that ID before editing
`vlt-lock.json`. It records no edits for that patch and leaves any existing pin
in place unless another accepted patch replaces it.

With a sibling `package-lock.json` (or another npm-family lock)
and no vlt install state, both are rewritten and `redirect_vlt_sibling_lockfiles` asks you
to delete the lock your installs do not use.

**Hosted: reinstall and heal.** vlt never re-extracts an installed package when only its
lock integrity or URL changes, so after a rewrite the installed tree is stale. `scan` and
`get --mode hosted` remove `node_modules/.vlt-lock.json` and each stale
`node_modules/.vlt/<DepID>` of a Socket-owned node, so the next `vlt install` extracts the
patched packages; `rollback` and `remove` do the same for the registry bytes. Nothing
outside the project, no link target and no copy socket-patch cannot judge is ever
removed. A stale copy of an optional dependency is kept, because `vlt install` does not
put back a removed optional dependency; the advisory says to run `vlt ci` instead, and to
upgrade to vlt 1.0.5 first when every dependency is optional (vlt 0.0.0-30 … 1.0.4 install
no optional dependency from the lock of such a project; mixed projects install it on every
release). The advisory names the kept copies by what they are: unpatched copies after
`scan`/`get`, patched copies after `rollback`/`remove`, and, after a hosted → vendored
takeover, the installed copies of the now-vendored optional dependencies (whatever bytes
the hosted pin left installed). That takeover changes the node to a `file:` link,
so a plain `vlt install` relinks it on supported releases from 0.0.0-19 through
0.0.0-29 and on vlt 1.4.0 and later.
`--no-vlt-install-cleanup` (or
`SOCKET_NO_VLT_INSTALL_CLEANUP`) keeps the tree. `redirect_vlt_reinstall_required` says
what happened and what to run; a stale or unchecked copy is never attested by the run's
`--vex`.

**Hosted: vlt behaviors to know.**
- The pin survives `vlt ci`, frozen installs and `vlt install <new>`, except that
  1.0.0-rc.6 … rc.17 drop slot [3] of every default-registry node on a re-save and keep
  the patched integrity: the next `vlt ci` then fails `EINTEGRITY` (loudly, never
  silently unpatched) until `scan --mode hosted` re-pins, and `rollback` reports drift
  with that remedy.
- `vlt update` re-resolves an unchanged exact spec from 1.0.8 on, dropping the redirect
  (and the run's VEX then no longer attests it); 0.0.0-20 … 1.0.7 keep the locked node.
- vlt enforces tarball integrity only on a cold fetch (every release except 0.0.0-1): a
  warm cache keyed by URL serves stale bytes even when the integrity differs. Hosted
  artifact URLs are immutable per artifact for that reason.
- 0.0.0-16 … 0.0.0-24 ignore `vlt-lock.json` unless `vlt.json` declares `"modifiers": {}`
  (`redirect_vlt_old_lockfile_ignored`), rc.7 … rc.29 re-resolve from public npm when a
  scalar `registry` is configured (`redirect_vlt_scalar_registry_ignored`), and a lock
  with no `lockfileVersion` is silently re-resolved by vlt ≥ rc.15
  (`redirect_vlt_lockfile_version_missing`). Each keeps the run's VEX from attesting.
- **Documented gap:** a `lockfileVersion` 1 lock that sets both `registry` and
  `registries.npm` may come from rc.15 … rc.29 (which ignore the lock) or from ≥ rc.30
  (which do not); the lock cannot tell them apart, and 1.x users commonly set both, so
  no warning fires for it.
- From rc.33 every install, `vlt ci` included, needs registry config (`vlt.json`
  `config.registries.npm` / `config.registry`, `VLT_REGISTRY`, or `vlt setup`), and from
  1.0.5 `registries.npm` specifically. socket-patch never writes `vlt.json`.

**Vendored: directory artifacts (the D19 layout).** A direct dependency of the root or of
a workspace member is vendored as a patched package directory,
`.socket/vendor/npm/<uuid>/<name>-<version>/node_modules/<name>/`, never a tarball: vlt
links a `file:` directory in place, and the extra `node_modules/<name>` level lets a
package that `require()`s its own name resolve itself. The payload's `devDependencies`
are dropped from its `package.json` (vlt would otherwise try to install them). The uuid
directory carries a `.gitignore` that re-includes the payload (`!*`) against the project's
own ignores (`node_modules`, `dist/`, `*.map`, …) while ignoring the links vlt creates
inside it, and a `.gitattributes` (`* -text -filter -ident -working-tree-encoding`) that
turns off EOL conversion and overrides the project's clean/smudge filters, such as a Git
LFS `*.tgz` rule, so an `autocrlf` or LFS-less checkout stays byte-exact (#1541). A tarball
an older release already committed as an LFS pointer stays one until it is re-added:
after the next vendored run or `socket-patch repair`, `git add --renormalize
.socket/vendor/npm` and commit. The lock's node becomes a `file` node, the importer edges and the
importers' `package.json` specs move to the `file:` path, and every moved entry is placed
where vlt's own serializer puts it, so `vlt ci` keeps the lock byte-identical. Transitive
targets are refused (`vendor_vlt_transitive_unsupported`: vlt silently reverts
transitive lock surgery), as are several instances of one `name@version`, modifier
variants, importer peer edges, foreign registries, a git, remote-tarball or local-directory
node of the same package and a dependency declared in several fields
(`vendor_lock_entry_unsupported`), and a package with a `preinstall`, `install`,
`postinstall`, `preprepare`, `prepare` or `postprepare` script or a `binding.gyp`, which
`vlt build` would build inside the committed directory (`vendor_vlt_build_scripts_unsupported`,
also when an earlier release already vendored it); use hosted mode for those. From vlt 1.0.8 a root
dependency with resolved peers carries a `~peer.<hex>` extra even with one peer context (a
workspace member's a `~peer.N` one from rc.15): vendored mode writes its `file` node
without the extra, exactly as vlt writes a `file:` dependency, keeps its peer edges, and
`vendor --revert` restores the extra. vlt 0.0.0-31 … rc.5 cannot reinstall a vendored
`file:` dependency without the lock (`vendor_vlt_legacy_lockfile` on era-A locks: `··` ids,
or URL-segment ids equal to a scalar `registry`), and A0 locks are refused. On 0.0.0-30 … 1.3.8 a
plain `vlt install` keeps an optional dependency's installed upstream copy after
vendoring; `vendor_vlt_reinstall_required` says to run `vlt ci` (or delete `node_modules`
and run `vlt install`) to link the vendored directory, and to upgrade to vlt 1.0.5 first
when every dependency is optional (0.0.0-30 … 1.0.4 install none from the lock). The same advisory names any dependency whose
`node_modules` link still resolves to vlt's store, and `vendor --revert` repeats it for an
optional dependency (a plain `vlt install` keeps the link to the removed vendored
directory) or a link still into the vendored directory. On vlt 1.4.0 and later, a plain
`vlt install` relinks optional dependencies after both vendoring and reverting.

`vendor --revert` undoes every recorded surface or none, and removes the directory only
when nothing the project installs from still names it. A lock edge the ledger never
recorded that still reaches the vendored node, such as the edge of a workspace that was
pointed at the vendored copy after vendoring, leaves the whole revert alone as drift
(`vendor_lock_entry_drifted` names the edge and its `package.json`): undoing the node
under it would leave that edge dangling. Anything else that still names the uuid
directory (an importer `package.json` with no lock edge behind it yet) keeps the directory
and the ledger entry (`vendor_revert_residual_reference` names it) with the recorded
wiring restored.
`vendor --revert --dry-run` replays the same records without writing, so it reports the
same keeps, failures and reinstall advice as the real run.

A workspace directory that is a symbolic link is never written through: vendoring refuses
the package (`vendor_lock_entry_unsupported`) before anything is staged, and a revert
leaves a record for its `package.json` alone as drift. The `nodes` and `edges` sections are
edited line by line, so a lock is taken as canonical only when the lines found for them
are the top-level members themselves; one with a same-named member nested elsewhere at
that indent is refused (`vendor_lockfile_version_unsupported`) by vendoring and revert
alike.

**Workspace members.** vlt installs a workspace member from the root's `vlt-lock.json`
and ignores any lock in the member, so a hosted or vendored run from a member is refused
(`redirect_workspace_lockfile_elsewhere`, `vendor_lockfile_missing`) and names the root
to run from. The root lists its members in `vlt.json` `workspaces`; when that field is
absent, in `package.json` `workspaces`; and from vlt 1.4, when both are absent, in the
`packages:` of `pnpm-workspace.yaml`. vlt 1.3.8 and older ignore `pnpm-workspace.yaml`,
so its directories count as members only when the root lock has an edge from one of them,
which only vlt 1.4 writes (#1564).

**Agent mode.** `apply` and `rollback` patch every store copy of a `name@version`
(legacy and tilde DepIDs, peer and modifier variants, transitive-only packages) and
replace each file instead of writing through it, so vlt 1.2's shared store (hardlinked on
Linux) and every other project linked to it keep their bytes. A patch survives `vlt
install`, `install <new>`, `uninstall` and frozen installs; `vlt ci` and deleting
`node_modules` restore the upstream bytes; run `socket-patch apply` after them.

**Locale.** vlt sorts its lock with the process locale for one key, so byte-stability is
claimed only for `en`-equivalent locales (`LANG` unset, `C`, `POSIX` or `en_US`); every vlt
test job sets `LANG=C` and `LC_ALL=C`. Vendored ownership and revert match by entry text,
so they do not depend on the order.

**Compatibility of ledgers.** vlt vendor ledgers (`flavor: "vlt"` entries) require the
socket-patch release that adds vlt support: an older release does not understand them.
Hosted vlt pins need no ledger (v5.0): `rollback` restores them from the npm registry.

## Cargo and Python in a pnpm workspace

pnpm 12.4 and later can install [Cargo](https://pnpm.io/cargo) and
[Python](https://pnpm.io/python) dependencies alongside JavaScript packages.
Enable each installer in `pnpm-workspace.yaml` and keep the native locks
(`Cargo.lock` and `pylock.toml`) with their projects. The npm lock format is
independent of both. For separate projects, run the commands in the directory
that holds the corresponding lock.

```yaml
cargo:
  enabled: true
python:
  enabled: true
```

**Patch both installed environments** from a project containing the two
locks. Use a Cargo version that reads pnpm's generated source config
(Cargo 1.95 or newer for the optional include).

```sh
pnpm install --frozen-lockfile
socket-patch scan --mode agent --ecosystems cargo,pypi
```

Run `socket-patch apply` after subsequent installs. pnpm can put its
original Cargo links back and recreate the Python environment. Agent mode
uses the `.venv` beside pnpm's `pylock.toml` even when a different
environment is active, and updates the installed files and `RECORD`. For crates.io
dependencies it checks the pin in `Cargo.lock`, copies the source into
the project's `.pnpm/crates` directory, updates `.cargo-checksum.json` and
switches only that project's link. Other projects keep using the shared
store. A scan from a Cargo member uses the lock beside pnpm's generated
source. On Windows the project-local link uses an NTFS junction.
Rollback restores the original link when the copy matches the
store again. Local edits keep the copy in place.

**Recover an older shared Cargo patch.** With early pnpm 12 directory
sources, older socket-patch releases could edit a crate in the shared store.
If rollback reports that path, stop builds that use the store and move
only the reported crate directory aside as a backup. Run
`pnpm install --frozen-lockfile` in a workspace whose `Cargo.lock` still
selects that crates.io release, using the same store. pnpm fetches the
original crate again. Retry `socket-patch rollback` in the patched project.

**Keep patches across installs** by scanning each ecosystem in its own
mode, then verifying a frozen install.

```sh
socket-patch scan --mode vendored --ecosystems cargo
socket-patch scan --mode hosted --ecosystems pypi
pnpm install --frozen-lockfile
```

- Cargo uses a local `[patch.crates-io]` dependency. Commit the vendored
  tree, including its `.gitignore` and `.gitattributes`. The `.pnpm`
  directory below the patch UUID keeps pnpm from installing the crate as
  a separate project, even when the workspace includes every Cargo project.
  pnpm cannot resolve a separate hosted registry for each patched crate.
  Hosted mode also skips Cargo if it finds a `pnpm-workspace.yaml` but
  cannot read it to check whether the Cargo installer is enabled.
- Python uses the selected public PyPI wheel in pnpm's `pylock.toml`.
  Hosted mode replaces the URL and SHA-256 while retaining the filename,
  environments and tags. For a project installed from `requirements.txt`,
  it keeps the direct requirement and pnpm's recorded input in sync.
  pnpm requires a downloadable wheel. Use agent mode when the lock needs
  multiple wheels, has a user-defined source or cannot use the hosted wheel.

See the [pnpm compatibility tests](testing/pnpm-compatibility.md#cargo-and-python)
for the versions and install steps covered.

## PyPI: projects without a virtualenv

A Python project with no environment of its own (no `.venv` or `venv`, no
activated environment, no environment its manager created) installs into
the interpreter on `PATH`. socket-patch reads that interpreter: it asks
`python3` (else `python`, else `py`), run from the project directory, for
its site-packages and user site, and reads only those directories.

An interpreter on `PATH` that sits in a virtualenv (a Docker image's
`ENV PATH=/opt/venv/bin:$PATH`) or in a conda environment other than the
root is the project's own environment, like an activated one, and
everything in it is the project's.

Any other interpreter is shared, the conda root (`base`) included.
Homebrew formulae, distro packages, conda's own dependencies and other
projects install into it too, so a package being installed there does not
make it this project's. `scan` keeps only:

- the packages the project declares: every requirement in a
  `*requirements*.txt` or `*requirements*.in` file at the top level or one
  directory down (`docs/requirements.txt`), in a `.txt` or `.in` file of a
  top-level `requirements/` directory and in their `-r` includes, plus the
  `[project]` `dependencies` and `optional-dependencies` and the
  `[dependency-groups]` of `pyproject.toml`;
- the installed packages those require, through their `Requires-Dist`
  metadata. A requirement behind an extra counts only when that extra is
  asked for (`requests[socks]`). Other markers, such as a platform test,
  are not evaluated;
- the packages `.socket/manifest.json` records a patch for, declared or
  not: `socket-patch get <name>` patched them on purpose.

A project that declares nothing, or whose declared packages are not
installed, has no packages there. Install them first
(`pip install -r requirements.txt`), preferably into a virtualenv. When
the interpreter does hold packages and the project declares none of them,
the scan ends with `No packages found: the N packages installed in the
Python on PATH are not ones this project declares`.

The filter is skipped, and every package in the interpreter is reported,
when nothing states the project's dependencies (its only marker is a
`pyproject.toml` that configures tools, and it has no requirements file in
the places above) and when socket-patch cannot read every declaration: a `setup.py` or
`setup.cfg`, a `poetry.lock`, `pdm.lock`, `uv.lock` or PEP 751 lock,
`dynamic` dependencies, dependencies in a `[tool.poetry]`, `[tool.pdm]`,
`[tool.uv]`, `[tool.rye]` or `[tool.flit]` table, Hatch environments
(`hatch.toml` or a `[tool.hatch.envs]` table), a requirement on a local
directory other than the project itself or on an archive that is not a
wheel, a `${VAR}` in a requirements line, or a declaration that cannot be
read.

The other interpreters on the machine, and the environments tools keep for
themselves (`uv tool install`, pipx apps, the Poetry installer, PDM's
global project), are never read for a project. Use `--global` to patch
those.

`apply`, `rollback` and `vex` find the packages of recorded patches by name
and version in the same interpreter, and `socket-patch get <name>` and
`socket-patch show <name>` resolve a name among everything installed there. The filter applies to `scan`
discovery only.

`scan --prune` does not drop the record of a patch whose package is no
longer reported while an installed copy is still patched
(`pypi_installed_patch_kept`): the record holds the only data that can
restore that copy. `socket-patch rollback <purl>` restores it and drops the
record; add `--global` when the copy is in another interpreter or a tool's
environment. Copies outside the interpreter are looked for only when the
project installs into a shared one. A `--prune` that is skipped because
the scan found nothing reports the same warning, and drops no record.

## PyPI: `RECORD` after an agent-mode patch

Every installed distribution has a `<name>-<version>.dist-info/RECORD`: one row per
file the installer wrote, with the file's sha256 and size. `pip uninstall` and
`uv pip uninstall` delete the files it lists, and tools that verify an environment
compare it with the files on disk. Agent mode patches files in place, so `apply`
also brings the rows of those files in line, and `rollback` puts them back:

```text
# before                                            # after `socket-patch apply`
six.py,sha256=TOOfQi7n…BBrM,34549                   six.py,sha256=njH3cchi…b9g,34586
                                                    six_added_by_patch.py,sha256=eVifJquF…qv8,41
```

- The row of a replaced file gets the new hash and size. Nothing else in the file
  changes: not the other rows, not their order, not the line endings (pip writes
  CRLF, uv LF).
- A file the patch adds gets a row at the end. Without one, uninstalling or
  upgrading the package would leave that file behind in site-packages, where it
  could be imported next to a version it was not written for. A file the patch
  adds that is already there with the patch's content is taken for the patch's
  own: it gets its row, and `rollback` deletes it. If another package also
  installs that very file with the same content, both `RECORD`s list it
  afterwards, and uninstalling or upgrading the patched package (or rolling the
  patch back) removes it for the other package too. Reinstall that package to
  get the file back.
- `rollback` (and `remove`) restores the rows with the files, and takes the added
  row out again. After apply then rollback the `RECORD` is byte for byte what the
  installer wrote.
- A row is only rewritten when it describes the file as it was just before the
  patch. A row somebody else changed, a row with no hash or with another hash
  algorithm, and a replaced file that has no row are left as they are, and `apply` warns
  (`pypi_record_stale` in `--json`) that the `RECORD` does not describe the patched
  files. The same warning covers an install with no `RECORD` to rewrite
  (`.egg-info`, distro packages), a `RECORD` that is a symbolic link, and one that
  cannot be written. None of these fails the patch.
- A copy conda built is recorded in the environment's `conda-meta`, which
  socket-patch does not rewrite, so its `RECORD` is left alone too and the warning
  names conda's (or pixi's) reinstall. A wheel pip or uv installed into a conda or
  pixi environment is rewritten like any other, and `apply` then prints a note
  (`pypi_reinstall_reverts` in `--json`) that `pixi reinstall`, or a reinstall with
  conda or pip, restores the upstream files. In a plain virtualenv a `RECORD`
  brought in line prints nothing.
- The `RECORD` warning is printed once for a run and names the packages it is
  about: the package, or `4 packages (…, …, … and 1 more)` for several. The
  reinstall note is printed once and names none. `--json` has one `sidecars[]`
  record per package.
- A run that is killed partway is finished by the next one, as far as `RECORD`
  can be. `rollback` run again restores the remaining files and puts back the
  rows of all of them: the machine that applied the patch holds the patched
  files' bytes to check the rows against (where they are gone, it warns that a
  row does not describe its file). `apply` run again patches the remaining
  files, brings their rows in line, and lists a file the patch adds whichever run
  created it. The row of a file the killed run had already *replaced* is
  different: it can only be told from a row somebody else wrote by the file's
  original bytes, which `apply` does not download. Unless they are stored (an
  earlier rollback fetched them), that row stays as it was and `apply` warns on
  every run, naming the remedy: `socket-patch rollback --preserve-state` followed
  by `socket-patch apply`. A run that finds nothing left to write still checks
  `RECORD`, and repairs or reports it the same way.
- An environment patched by a release from before this rewrite has a `RECORD` that
  still describes the unpatched files. `apply` there warns on every run, because it
  cannot tell those rows from rows somebody else wrote: it keeps no copy of the
  files as they were. `socket-patch rollback --preserve-state` followed by
  `socket-patch apply` (or a reinstall of the package followed by `apply`) brings
  `RECORD` in line. Without `--preserve-state` the rollback also drops the patch
  from the manifest, and `apply` would have nothing to apply.

Reinstalling the package (`pip install --force-reinstall`, `uv pip install
--reinstall`, `uv sync --reinstall`) still restores the upstream files, as before:
run `socket-patch apply` after it, or use hosted or vendored mode, where the lock
itself points at the patched wheel.

## PyPI: pixi projects

[pixi](https://pixi.sh) installs a project's packages into conda environments of its
own, one per environment of the workspace, under `.pixi/envs/<name>`. Most Python
packages of a pixi project come from conda channels (conda-forge repackages the PyPI
release), and the rest are PyPI wheels pixi installs with uv. Both kinds land in the
environment's `site-packages` with their `.dist-info` (or `.egg-info`) metadata, and
both are patched in place by **agent mode**:

```sh
pixi install                       # or any pixi command that installs the environment
socket-patch scan --mode agent     # records the patches in .socket/ and applies them
git add .socket && git commit      # keep the patches
# afterwards, locally and in CI:
pixi install && socket-patch apply
```

- **Discovery needs no activation.** `scan`, `apply`, `rollback`, `remove`, `repair`
  and `vex` find every environment under `.pixi/envs/` from the project root, without
  `pixi run` or `pixi shell`. With pixi's `detached-environments` setting the
  environments live under pixi's cache and `.pixi/envs` is a link to them, which is
  followed (pixi leaves no such link on Windows; run socket-patch through `pixi run`
  there, which names the activated environment). A venv another tool keeps in the same
  project (`./.venv`, an activated `VIRTUAL_ENV`) is still crawled, ahead of pixi's
  environments. `scan --global` also reads the tool environments `pixi global install`
  creates under `$PIXI_HOME/envs` (default `~/.pixi/envs`).
- **A project only pixi installs never falls back to the Python on `PATH`.** With a
  `pixi.toml` or `pixi.lock` at the root and no environment installed, nothing is
  installed for the project; the scan says so instead of crawling the system
  interpreter. A file pip installs from beside pixi's files keeps that fallback,
  because the interpreter on `PATH` may then hold the project's packages (a container
  image that runs `pip install -r requirements.txt`, a library that keeps pixi for
  development and is `pip install`ed in CI): a `requirements.txt`, `setup.py` or
  `setup.cfg`, or a `pyproject.toml` with a `[build-system]` table. A `pyproject.toml`
  that only holds project metadata or tool settings does not.
- **Environments are a project's only beside pixi's files.** `.pixi/envs` is read
  where a `pixi.toml` or `pixi.lock` is. In the home directory the same path holds
  the tool environments of `pixi global install`, which only `--global` reads.
- **From a workspace member directory, use `pixi run`.** The environments are under the
  workspace root's `.pixi/envs`. Run from a member directory (one with a `pixi.toml` of
  its own and no environments of its own), socket-patch uses the environment `pixi
  run` or `pixi shell` activated for that workspace; without an activation it finds
  none there. A directory below the root that is not a pixi project (another tool's
  project in the same tree) is not given the workspace's environment.
- **A venv layered on a pixi environment** (`--system-site-packages`, built on the
  environment's Python) hides, for its own interpreter, the packages it installs too.
  The environment's copies are still patched: `pixi run` imports them.
- **A conda build is patched only as the PyPI release it repackages.** A patch is
  made from a PyPI release and records the hash of each file it replaces there. A
  copy conda built (its `INSTALLER` says `conda`, or it has none; when a release
  has both a `.dist-info` and an `.egg-info`, either one saying so is enough)
  takes that patch
  only when all of this holds, and no flag changes it, `--force` and
  `--allow-patch-conflicts` included:
  - the copy holds no compiled code: its `WHEEL` says `Root-Is-Purelib: true`, or,
    for an install without one (`.egg-info`), the conda package's own file list
    (its record in the environment's `conda-meta`) holds no shared library. When no
    record there lists the copy, the files of its top-level modules are looked at
    instead, and a shared library among them counts as its own;
  - the patch is not for a platform wheel;
  - every file the patch replaces has the release's bytes, and the patch replaces at
    least one file. A file that differs (a recipe that changes the source) is never
    overwritten, and nothing of the copy is changed.

- **Compiled conda packages are not supported yet, and are skipped.** A compiled
  conda package (`pillow`, `numpy`, `brotli-python`) is built separately from the
  PyPI wheel and links conda's own libraries, so it is never that release, even
  when the Python file a patch touches is identical. Nothing is written to one, and
  it never fails a run:
  - `scan --mode agent` and `get <purl>` leave its patch out when every installed
    copy of the package is one, with the warning `conda_build_not_pypi_release`;
    nothing is recorded and the exit status is unchanged. A package that also has a
    copy pip or uv installed keeps its patch, for that copy. (`get <uuid>` names one
    patch, so it records it; its apply then skips the copy.)
  - `apply` skips the copy when its patch is in the manifest already (recorded on
    another machine, or for another copy of the package): a `Warning:` line with the
    same code, `N not supported` in the summary, a `skipped` event under `--json`,
    and the exit status unchanged. `apply --check` does not report the copy as out
    of sync.
  - The package stays unpatched in that environment, so `vex` does not attest it
    as patched there.

  A pure-Python conda build that cannot take a patch already in the manifest still
  makes `apply` fail for that copy: with `conda_build_not_pypi_release` for a
  platform wheel's record on its own (the error names `socket-patch remove`, which
  drops the record), or with `no matching variant found` when a replaced file
  differs. A copy that already holds the patch, as one an earlier release patched
  does, has nothing written to it and is reported as already patched, compiled or
  not. A release with a platform wheel beside its
  pure-Python one has a record for each: on a pure-Python conda build the pure
  wheel's record patches the copy, and the platform wheel's is not an error there
  (it reads as already patched, as its file is). A copy that fails is reported
  once. `--strict` is as strict as anywhere else. A wheel
  that pip or uv installed into the environment (`[pypi-dependencies]`, or `pip
  install` in a conda environment) is the PyPI release itself and is patched as
  anywhere else. **Not compared:** the files a patch leaves alone. A patch record
  holds no hashes for them, so a recipe that changes another module of an otherwise
  identical build is not seen. In one project's 51 pure-Python conda-forge packages,
  45 were the PyPI wheel byte for byte and 6 differed in a file (a generated version
  file in most; one module in `setuptools`).
- **What undoes a patch.** `pixi install` and `pixi run` leave an installed
  environment's files alone, so a patch survives them. `pixi reinstall`, `pixi clean`,
  a deleted `.pixi/` and any change that makes pixi relink the package restore the
  upstream files; `socket-patch apply` puts the patch back. pixi links an
  environment's files from its package cache: a patch replaces the environment's file
  with a new one, so the cache and every other environment built from it keep the
  upstream bytes.
- **Hosted and vendored mode do not support pixi.** pixi installs from its own lock
  (`pixi.lock`), and a package a conda channel provides cannot be pointed at a patched
  PyPI wheel: pixi keeps the conda package and ignores a PyPI source for the same
  name. `scan` in its default hosted mode therefore changes nothing in a pixi project
  and warns `redirect_pypi_pixi_project`, which names the agent-mode steps above
  (exit 0). `scan --mode vendored` refuses each patch (`pypi_no_requirements`, or
  `pypi_pyproject_only` when the project keeps a `pyproject.toml`), writes nothing and
  exits 1; its message names agent mode too. `pixi.lock` is not read as a lockfile: a
  fresh checkout has no packages until `pixi install` has run. A project that also
  has a lock another tool installs from (a `uv.lock` for a `.venv` beside pixi's
  environments) is still rewired for that tool; the copy in the pixi environment is
  then reported as `redirect_pypi_stale_install`, whose remedy names agent mode.
- **Tested against real pixi.** `scripts/backtest-pixi.py` runs these flows on pinned
  pixi releases; see [pixi compatibility](testing/pixi-compatibility.md).

## Maven & NuGet caveats

Honest limits of the Maven and NuGet flows — documented behavior, not bugs:

* **Fail-closed by version suffixing (hosted Maven).** Maven has no lockfile, so hosted
  mode pins the patch a different way: the Socket patch server (`patch.socket.dev`)
  exposes the patched jar
  under a globally-unique `<version>-socket.<hex8>` suffix that exists **only** on the
  injected `socket-patch-<uuid>` repository. The rewriter pins that suffixed version
  explicitly — it rewrites the literal `<version>`, or (for a transitive / managed
  dependency with no literal version in your pom) adds a `<dependencyManagement>` entry —
  so a resolver that can't reach the Socket repo, or is handed different bytes, has
  nowhere to fall through to: the build **hard-fails** instead of silently resolving the
  unpatched upstream artifact. The `<repository>`'s `checksumPolicy=fail` still verifies
  the transport-level `.jar.sha1` sidecar on top. A `${property}` version is patched
  without stranding an artifact that shares the property (see **Property versions**
  below). A literal version
  that matches neither the base nor the suffixed value is skipped
  (`redirect_maven_dep_version_mismatch`). A `<base>-socket.<hex8>` literal left by an
  earlier hosted patch for the same release (the pom declares that patch's
  `socket-patch-<uuid>` repository) is re-pinned to the new suffix: the superseded
  `socket-patch-<uuid>` repository and its Trusted Checksums entries are removed, and a
  repository whose grant URL changed (a rotated token) is refreshed in place. A suffixed
  literal no hosted repository in the pom minted (a vendored `socket-patch-vendor-<uuid>`
  pin, say) is still a mismatch and is skipped.
  The rewriter reads the pom the way Maven builds the project: markup inside comments,
  CDATA, `<build>` / `<reporting>` (plugin classpaths), `<pluginRepositories>`,
  `<distributionManagement>` and `<profiles>` is never matched or edited, and the
  repository and `<dependencyManagement>` pin always land in the project's own top-level
  sections (an existing self-closed `<repositories/>` or `<dependencyManagement/>` is
  expanded in place, so Maven never sees a duplicated tag). A GA declared only in such
  markup counts as transitive and gets the top-level pin; a versioned declaration inside
  `<profiles>` (a literal or a `${property}`) is left as-is and reported
  (`redirect_maven_profile_dependency_unpatched`), because an active profile's version
  beats the pin, and when a profile holds the GA's only declaration nothing is pinned.
  A `${property}` groupId or artifactId is resolved from the pom's own `<properties>`
  before matching, so `<groupId>${ct.group}</groupId>` is rewritten like a literal. One
  the pom does not define (a parent's) may be the patched GA, and then its own version
  wins: the dep is refused and the run writes nothing for it
  (`redirect_maven_coordinate_unresolved`), and `vex` does not attest a pin past such a
  declaration.
  The grant serves the main jar only: a `<classifier>` variant keeps its version
  (`redirect_maven_classifier_unsupported`), and the literal-or-pin decision is made from
  the classifier-less declarations. A `sources` / `javadoc` variant at the patched release
  only warns; any other variant there (tests, a native build) would keep unpatched code on
  a classpath, so the dep is not redirected.
* **A pin follows the version Maven selects (hosted and vendored Maven).** A
  `<dependencyManagement>` pin makes every occurrence of an artifact one version, so it
  is written only where Maven selects the patch's base version already. The scan reads
  what Maven selects from the project's poms and the poms the Maven local repository
  holds, module by module, without running Maven: the nearest declaration wins, the
  first declared on a tie; the project's own management overrides transitive versions;
  an `<exclusion>` removes what is below it; a range takes the highest version the
  cached `maven-metadata-*.xml` lists. When the build selects another version (a newer
  or older one nearer the root, the project's own declaration, an excluded path, a
  range), or does not resolve the artifact at all, the patch for that base version has
  nothing to patch: the run writes nothing for it, exits 0, and one line names the version
  Maven selects instead (`redirect_maven_version_not_selected`, vendored
  `vendor_maven_version_not_selected`). A patch for the version that is selected is
  still looked up and applied. When the selection cannot be read (most often because
  the project was never resolved, so the local repository lacks its poms; one pom
  missing among what a module resolves holds back every new pin in that module, since
  it may hold a version range and a range binds at any depth), a
  declaration that already names the base version is still rewritten where it stands,
  and no new pin is written (`redirect_maven_selection_undetermined`, vendored
  `vendor_maven_selection_undetermined`): the line names the remedy, `mvn -q
  dependency:resolve` and a re-scan when a pom is missing from the local repository,
  else a declaration of the artifact at the patched version. Vendored pins are placed
  when a patch is first wired and stay where they are on every machine afterwards; a
  pin for a version the build no longer selects is removed on the next run. Agent mode patches a cached jar in place under its own coordinates, which
  cannot change what a build resolves; a version Maven only read the pom of has no jar
  to patch and is left out of an agent scan. Maven 4 builds, profiles that declare
  dependencies or management, relocations and dependency cycles are not modelled: the
  artifacts they touch count as not readable.
* **Multi-module reactors (hosted Maven).** A root that declares `<modules>` or
  `<subprojects>` (directly or in a profile, or a Maven 4 root whose subprojects Maven
  discovers) is patched module by module, with pom edits only, by the planner vendored
  mode uses. A declaration that names the patched version is rewritten where it stands,
  in whichever pom holds it. The `<dependencyManagement>` pin goes in the highest pom
  whose modules all resolve the artifact at that version or not at all: the root when
  the whole reactor agrees, else the modules that do, down to one module's own
  `pom.xml`. A module that resolves another version is never reached and resolves what
  it resolved before. Such a pin carries the comment vendored pins carry
  (`<!-- socket-patch <uuid>: g:a:v -->`), which is how a later run tells it from the
  project's own management. The `<repository>` goes in the local root every wired pom
  inherits (a module whose parent is not in the checkout gets its own), and the Trusted
  Checksums stay in the project root's `.mvn/`, which Maven also reads when it is
  started in a module directory or with `-f`; a module with a `.mvn` of its own is
  reported (`redirect_maven_trusted_checksums_unenforced`), since a Maven started there
  reads that one. When a pom of a reactor cannot be read, the run writes nothing for the
  patch (`redirect_maven_multimodule_unsupported`, with the reason). A pom that is there
  but is not UTF-8 text (re-saved as Latin-1 or UTF-16, say) is never taken for a missing
  one: the scan refuses the run and names it (`candidate_file_unreadable`), `vex` reports
  it as unreadable and attests no pin of that reactor, and `rollback` / `remove` change
  nothing until it is UTF-8 again, since it may hold part of a pin. The plan for a patch is
  written whole or not at all: a pom is never left naming a patched version without the
  repository that serves it, its checksum lines, and wiring a rollback can find. So a
  declaration only a `<profile>` holds is not rewritten on its own
  (`redirect_maven_profile_dependency_unpatched`), and neither is anything when the pom
  that must take the repository cannot (`redirect_maven_pom_unreadable`), or when a
  rollback could not put a pom back exactly (`redirect_maven_edit_not_reversible`). When
  a later scan takes out the last pin of a patch (the module it reached moved to another
  version), the repository and the checksum lines go with it. `vex` attests the patch
  only when every module that resolves the patched version, or may, is reached by a pin
  or a declaration; otherwise it withholds the statement and names the module
  (`vex_maven_reactor_root`). `rollback` and `remove` undo the wiring in every pom that
  carries part of it, or in none, and restore each byte for byte.
* **Property versions (hosted Maven).** A declaration whose `<version>` is a
  `${property}` is patched in one of two ways, and neither moves another artifact. When
  the reactor's own poms define the property once and nothing but declarations of the
  patched artifact reads it, the property's value takes the patched version and the
  declarations keep their text. Otherwise (a sibling artifact reads it too, a profile or
  `.mvn/maven.config` may redefine it, or a parent pom outside the checkout defines it)
  the one declaration takes the literal patched version, and the text it replaced is
  recorded in a comment right after it:
  `<version>1.2-socket.0a1b2c3d</version><!-- socket-patch:version ${lib.version} -->`.
  Rollback reads that comment back, so the declaration returns to its `${...}` text
  exactly. Such a declaration no longer follows the property: bump the property and the
  patched artifact stays where it is until the next `scan`. A property no pom of the
  checkout defines is read from what Maven selects for the modules that read the
  declaration; when that cannot be told (the parent pom is not in the local Maven
  repository yet) the declaration is left as it is (`redirect_maven_dep_unpinned`).
  A version-less declaration a parent or BOM manages needs no edit of its own: the
  `<dependencyManagement>` pin overrides the management. A single pom that inherits
  from a parent pom inside the checkout is read together with it: a property that parent
  defines is rewritten there, and the repository goes in the parent the pom inherits it
  from; `list`, `vex`, `rollback` and `remove` read both poms.
* **A parent pom can override a managed pin (hosted Maven).** For a dependency with no
  literal `<version>` in the root pom (a transitive one, or one whose version a parent
  manages), hosted mode pins it in the root pom's `<dependencyManagement>`
  (`redirect_maven_dep_management_added`). Maven applies a managed version only to a
  dependency that declares none, and a pom inherits its parents' `<dependencies>`: when a
  parent pom declares the package with a version, the build resolves that version and
  the pin does nothing. `vex` follows the parent chain through the checkout and writes no
  statement in that case (`vex_maven_parent_declares`, naming the parent pom). Declare
  the package in the root pom's `<dependencies>` with no `<version>`: its own
  declaration replaces the inherited one, and the pin then governs it. When the parent is
  not in the checkout (`<relativePath/>`, as Spring Initializr writes it, or a parent
  resolved from a repository), `vex` cannot read what it declares, so a managed-only pin
  is attested only after a build has resolved the patched version: until then it is
  omitted as `package_not_found`. A pin on the root pom's own declaration is not
  affected.
* **Trusted Checksums reinforcement (hosted Maven, 3.9.4+).** When the patch server
  supplies both the jar and pom sha256, the rewriter also emits Maven
  [Trusted Checksums](https://maven.apache.org/resolver/expected-checksums.html) files —
  `.mvn/maven.config` resolver args plus `.mvn/checksums/checksums.sha256` entries
  pinning both artifacts under the suffixed version's local-repo path (merging into any
  pre-existing user config / checksum set; a conflicting value is never overridden and
  surfaces `redirect_maven_trusted_checksums_conflict`). This is an **independent
  client-side content pin** on top of the transport check. It requires **Maven 3.9.4+**.
  Older releases leave the `.mvn/*` files inert, and only the transport `.sha1` check
  guards the Socket-served bytes. The version suffixing above still fails closed on its
  own.
  - **3.9.0 / 3.9.1** do not interpolate the basedir the config uses, so the summary
    file is never found.
  - **3.9.2 / 3.9.3** ignore `checksumAlgorithms=SHA-256` and check SHA-1 only.
  - **Below 3.9** there is no Trusted Checksums post-processor.
  - **Maven 4** enforces the pin only in a project that declares Maven 4 (below).

  **How the directory is named.** Maven reads a relative `basedir` from the local
  repository, so the config names `.mvn/checksums` through a property, and no property
  is right on every Maven:
  - `${maven.multiModuleProjectDirectory}/.mvn/checksums` is what hosted mode writes by
    default. Every Maven 3 launcher defines it wherever the build is started (the
    project root, a module directory, `mvn -f <project>/pom.xml` from another
    directory), so the line breaks no build and the pin is enforced from 3.9.4 on.
    Maven 4 does not interpolate it: a Maven 4 build of such a project runs as if the
    pin were not there.
  - `${session.rootDirectory}/.mvn/checksums` is written for a project that declares
    Maven 4: its Maven Wrapper pins Apache Maven 4, or its root `pom.xml` is of a model
    newer than 4.0.0 (its `<modelVersion>`, or with none, the version its namespace
    names; `<modelVersion>4.0.0</modelVersion>` under the 4.1.0 namespace is a 4.0.0 pom,
    which Maven 3 builds). Maven 4 defines the property in every invocation. Releases up
    to 5.1.0 wrote this form for every project, which stopped **Maven 3.9.2 to 3.9.8**
    from starting at all with `-f` from outside the project (`Illegal use of undefined
    property: session.rootDirectory`).

  If Maven 4 builds your project and nothing in the checkout says so, declare it: with
  the default form a Maven 4 build does not enforce the pin, and the CLI cannot see
  which Maven you run.

  **A project wired by an earlier release is healed.** Every `scan --mode hosted` that
  finds the six settings standing together as hosted mode wrote them, in the spelling
  that is not this project's, rewrites that one line in place (`redirect_maven_config`,
  `rewritten`, `key: "trustedChecksumsDirectory"`). It does so whatever the scan
  redirects: when no patch applies any more (a dependency bumped past its patched
  version), in a reactor root, when no checksum line is left, when a later line switches
  the pin off. A scan with nothing to redirect reads `.mvn/maven.config` for this alone
  and takes the write lock for the change when it can. The heal never fails a run: when
  the lock is held elsewhere, or `.mvn/maven.config` is a symbolic link, the line is
  left for a later scan. `rollback` and `remove` do the same to a config they leave in
  place. A directory line you wrote yourself (one
  that stands apart from the other five) is yours and is left alone, as is any other
  setting; `rollback` and `remove` recognise either form.

  The heal can trade something away, and says so. Taking `${session.rootDirectory}` out
  of a project that declares no Maven means a Maven 4 build of it no longer enforces the
  pin (Maven 3.9.4 and later 3.x still do). The run that changes the line warns
  `redirect_maven_trusted_checksums_maven3_only` (`maven_trusted_checksums_maven3_only`
  from `rollback` / `remove`). Declare Maven 4 and scan again to get the form Maven 4
  reads back.

  When the Maven the project declares does not enforce the pin as the config stands, the
  rewriter still writes the files and warns `redirect_maven_trusted_checksums_unenforced`,
  on every scan while that holds:
  - `.mvn/wrapper/maven-wrapper.properties` pins a Maven older than 3.9.4 (upgrade the
    wrapper);
  - the project declares Maven 4 and the directory line is one you wrote in the
    launcher's spelling, which Maven 4 does not read (set it to
    `${session.rootDirectory}/.mvn/checksums`). The scan that first meets that line also
    reports it as `redirect_maven_trusted_checksums_conflict`.

  Without a Maven Wrapper or a newer model, the CLI can't tell which Maven builds the
  project, so it doesn't warn.
  On Maven **3.9.4–3.9.8** a *mismatch* is enforced but reported unclearly; the
  readability fix landed in **3.9.9**
  ([MNG-8182](https://issues.apache.org/jira/browse/MNG-8182)). The args are
  `originAware=false` and `failIfMissing=false`, so one checksum matches the artifact
  from any repository and a dependency with no committed checksum still resolves — only a
  *mismatch* fails. A grant whose sha256 is not 64 hex digits writes no checksum line
  and warns `redirect_maven_trusted_checksums_invalid_hash`; a line an earlier run wrote
  for that suffixed version goes once the pin lands or is in place, and stays untouched
  for a dep the run refuses or skips. `vex` takes a pin's checksum as the
  content the project pins only when the pin is known to be enforced: `maven.config`
  enforces the file as Maven 3.9+ reads it (all five settings above with the values
  hosted writes, the directory in either form; `failIfMissing` aside), and the Maven the
  project declares reads the directory as the config spells it (a wrapper that pins
  Maven 3.9.4 or later, and below Maven 4 for the default form; Maven 4, by the wrapper
  or the model, for the `${session.rootDirectory}` form). A project that declares no
  Maven and carries the default form is enforced by Maven 3 only, so its checksum is not
  taken; the statement itself does not depend on it, since the suffixed version is the
  pin.
* **The Socket repository is asked only for the patched version (hosted Maven 3.9.2+,
  and Maven 4 in a project that declares it).**
  Maven asks a `<repository>` a pom declares, before Maven Central, for every artifact
  and parent pom its local repository does not hold yet. With each pin, hosted mode
  therefore also writes a prefix file for
  [Maven Resolver's remote repository filter](https://maven.apache.org/resolver/remote-repository-filtering.html),
  `.mvn/socket-patch/prefixes-socket-patch-<uuid>.txt`, listing the one path that
  repository serves (`/<group/path>/<artifact>/<version>-socket.<hex8>`), and two lines
  in `.mvn/maven.config` that switch the `prefixes` filter on and point it at
  `.mvn/socket-patch`. Maven then asks the Socket repository for the patched version's
  jar and pom and for nothing else, from the project root, a module directory or with
  `-f <project>/pom.xml` from outside the project. A repository with no file of its own
  in that directory is not filtered. This needs **Maven 3.9.2 or later**. Before 3.9 the
  two properties mean nothing, and 3.9.0 / 3.9.1 do not interpolate the directory, so
  the file is never found: those builds run as before, unfiltered. Behind a mirror the
  repository takes the mirror's id, so its file is not read and nothing is filtered.
  - **The directory follows the project's Maven, like the checksums directory.** The
    line names `.mvn/socket-patch` through `${maven.multiModuleProjectDirectory}`, which
    no Maven 3 build fails on wherever it is started. Maven 4 does not read that
    property, so a project that declares Maven 4 (a Maven Wrapper that pins it, or a
    root pom of model 4.1.0) gets `${session.rootDirectory}` instead, the only form
    Maven 4 reads; a Maven 4 build of a project that does not declare it runs
    unfiltered. A line in the other spelling is respelled by the next hosted scan (and
    by a `rollback` that leaves it), whatever the scan redirects: under
    `${session.rootDirectory}` it stops Maven 3.9.2 to 3.9.8 from starting with `-f`
    from outside the project. When that takes the filter away from a Maven 4 build of a
    project that declares no Maven, `redirect_maven_repository_filter_maven3_only`
    (`maven_repository_filter_maven3_only` on a rollback) says so. When the Maven
    Wrapper pins a Maven older than 3.9.2, the files are written all the same and
    `redirect_maven_repository_filter_unread` says that this Maven does not read them.
  - **One directory per build.** The filter reads its files from one directory, so
    once the two lines are committed every build of the project reads prefix files
    from `.mvn/socket-patch/` only. The scan that adds the lines says so, once
    (`redirect_maven_repository_filter_enabled`): a prefix file you keep anywhere else
    (the local repository's default directory, say) is no longer read. Move it into
    `.mvn/socket-patch/`, or name its directory on the build's command line
    (`-Daether.remoteRepositoryFilter.prefixes.basedir=...`, which wins over
    `maven.config`).
  - **Left to whoever configured it.** When `.mvn/maven.config` already configures the
    prefix filter another way, hosted mode writes neither the lines nor the file and
    warns `redirect_maven_repository_filter_conflict` for each patch; the pin still
    lands and the Socket repository stays unfiltered. The same holds where the two
    lines are not there yet and `.mvn/jvm.config` names the filter, or the environment
    of the machine that scans does (`MAVEN_OPTS`, `MAVEN_ARGS`, `JAVA_TOOL_OPTIONS`,
    `JDK_JAVA_OPTIONS`). To filter it yourself, list the path the warning names in a
    `prefixes-socket-patch-<uuid>.txt` file of your own directory. Only the scanning
    machine's environment is known: a flag a CI job passes is not. Once the two lines
    are committed they are the project's own: a later pin gets its file on any
    machine, whatever that machine's environment says.
  - **The directory line is hosted mode's.** If the line that names `.mvn/socket-patch`
    is there and the switch beside it went missing (a hand edit, a merge), the next
    pin that lands puts the switch back and writes its file. If you set the switch to
    anything but `true`, the filter is off and stays off: nothing is written for it,
    and `redirect_maven_repository_filter_conflict` says so. Remove that setting and
    scan again to filter. `rollback` treats the two the same way: it takes the
    directory line out and leaves a switch of your own.
  - **Never in the way of a pin.** The filter is an extra. Where it cannot be written,
    the pin lands without it and the scan says so
    (`redirect_maven_repository_filter_skipped`): a `.mvn/maven.config` that is a
    symbolic link or sits in a directory that does not take the write and does not hold
    the two lines yet; a `.mvn/socket-patch` that cannot take a file (it cannot be
    listed or written, or a file stands under its name); or a link, a directory or an
    unreadable file under the name of a pin's filter file.
  - **Written with the pin.** A file that did not list the pinned version would fail
    the build, so it is written from the pin's own coordinates, in the same run. A file
    that is there and lists the path is left as it is, whatever its line endings and
    whatever comment you added. A pin an earlier release wrote gets no file on a
    re-scan (a re-run stays edit-free, as for the Trusted Checksums): `rollback`, then
    `scan`, writes it. A file that is there and no longer lists the pinned path is
    rewritten by the next scan, pin in place or not: with the filter on, Maven 3.9.2
    and later refuse the pinned version over such a file.
  - **Never emptied.** When a scan takes a Socket repository out of the poms (a newer
    patch replaced it, or its last pin went), that repository's file stays exactly as
    it is: a scan writes files and removes none. No pom names its repository, so Maven
    does not read it, and it is the right file if the wiring comes back by a pom-only
    revert or a merge. `rollback` and `remove` delete it. With the last such repository
    gone, the scan takes the two lines out of `.mvn/maven.config`, unless the directory
    holds a file of your own, which is read through those lines.
  - **Taken out with the pin.** `rollback` and `remove` delete the files of the pins
    they restore, and any whose repository no pom declares any more. Once the directory
    is empty they also take the two lines out of `.mvn/maven.config`, byte for byte
    (the lines name a directory only hosted mode uses, so they are told from yours); a
    file of your own in that directory keeps them. A config they cannot write (a
    symbolic link, say) keeps the lines too, a filter file they cannot remove (it
    cannot be read, or its directory does not take the write) stays with the lines,
    and a directory they cannot list is left whole; the pins are restored all the
    same, and `maven_repository_filter_left` says what to remove by hand.
* **A Maven project's scan is scoped to its dependency graph.** The Maven local
  repository is shared by every project on the machine, so in project mode (no
  `--global` / `--global-prefix`) a Maven build's crawl (a `pom.xml`, no Gradle or
  sbt / Mill / scala-cli build beside it) keeps only the coordinates its poms reach:
  every reactor declaration (modules and profiles included, any scope), then each
  artifact's own non-optional `compile` / `runtime` dependencies, read from the poms the
  repository already holds, with versions from properties, parents, management and
  imported BOMs (the reactor's management applies to transitives, as in Maven). A
  version that cannot be determined (an undefined property, a range, a pom not in the
  repository) admits every cached version of that artifact. Artifacts another project
  cached are not scanned, so hosted mode never pins them and `vex` never attests them.
  A project that has never been resolved therefore finds nothing; resolve it once
  (`mvn -q dependency:resolve`) and scan again. An unreadable root `pom.xml` leaves the
  crawl unscoped.
* **Local-repository discovery reads coordinates from the path.** `scan` (and every
  other crawl of `~/.m2/repository`) takes a POM's groupId / artifactId / version from
  its directory when the file sits at the canonical
  `<group path>/<artifactId>/<version>/<artifactId>-<version>.pom` — the only place Maven
  writes one — without opening it. The path spells the group relative to the scan root,
  so each top-level group directory (`org/`, `com/`, ...) is confirmed first: the first
  canonical POM under it whose contents parse must name the coordinates its path does.
  A directory that fails that check — all of them when `--global-prefix` /
  `SOCKET_GLOBAL_PREFIX` / `MAVEN_REPO_LOCAL` names a directory above or inside the
  repository rather than the repository itself — is read content-first, as before. Any
  other `.pom` (a SNAPSHOT dir's timestamped POM, a hand-placed `extra.pom`, a group
  directory whose name holds a `.`) is parsed as before, falling back to the directory
  path when the POM names no usable coordinates. The one visible consequence: under a
  confirmed directory, a POM at a canonical path whose contents disagree with its
  directory (hand-placed, or a legacy upstream POM with mismatched coordinates) reports
  the directory's coordinates.
* **Warm `~/.m2` copies.** Vendored and hosted Maven both pin a suffixed
  `<version>-socket.<hex8>`, so a cached copy of the original version in `~/.m2` cannot
  shadow the patch. Audit conflicting copies of that suffix with
  `vendor --check --local-repo <path>`. A project vendored before v5 (the same-GAV
  `<repository>` wiring, which a warm `~/.m2` could shadow) is refused with
  `legacy_maven_root` until you run `socket-patch vendor --revert` and vendor again.
* **No Maven Wrapper (vendored).** Without `.mvn/wrapper/maven-wrapper.properties` the
  CLI can't tell which Maven builds the project, so `vendor` warns `vendor_jvm_degraded`
  twice: `maven_f_outside_root` (Maven 3.9.2–3.9.8 can't read the vendored tree with
  `-f` from outside the project) and `maven_mirror_of_all` (Maven before 3.9.2 reads the
  fallback file repository, which a `mirrorOf *` mirror captures). The patch is still
  applied. To clear them, add a Maven Wrapper pinned to Maven 3.9.9 or later, or make
  sure your `settings.xml` mirrors exclude `socket-patch-vendor` (for example
  `<mirrorOf>external:*</mirrorOf>` or `<mirrorOf>*,!socket-patch-vendor</mirrorOf>`).
* **`mirrorOf` mirrors (hosted Maven).** A `settings.xml` `<mirror>` whose
  `<mirrorOf>` is `*` or `external:*` (common in corporate environments) sends *every*
  repository to the mirror, the `socket-patch-<uuid>` repository hosted mode adds
  included. The patch resolves only at its suffixed version, which the mirror does not
  hold, so a project wired behind such a mirror **fails to build**. `scan --mode hosted`
  therefore reads the Maven settings of the machine it runs on before it writes a Maven
  pin, and wires nothing for a patch whose repository a mirror would take over: the run
  writes nothing for it (no pin in a pom, no line or file under `.mvn/`), exits 0, and
  `redirect_maven_mirror_captures_repository` names the mirror, the settings file that
  declares it, and the two ways forward:
  - **Leave the repository out of the mirror.** Add `!socket-patch-<uuid>` to its
    `<mirrorOf>` (`<mirrorOf>*,!socket-patch-<uuid></mirrorOf>`), with no space around
    it, on every machine that builds, then scan again. Maven compares whole repository
    ids: there is no pattern for "every Socket repository" (`!socket-patch-*` excludes
    nothing), and each patch has its own id, so each new patch needs its own exclusion.
  - **Use vendored mode, on Maven 3.9.2 or later.** `scan --mode vendored` commits the
    patched artifact and reads it through `maven.repo.local.tail`, which no mirror
    redirects. Maven reads that setting from 3.9.2 on. An older Maven reads a vendored
    patch through the `socket-patch-vendor` file repository, which a mirror of everything
    takes as well, so there vendored mode needs the mirror to leave `socket-patch-vendor`
    out (one id for every vendored patch). The warning says which applies: when the
    project's Maven Wrapper pins a Maven older than 3.9.2 it does not offer vendored mode
    as the project stands.

  What is read: the user settings (`-s` / `--settings` in `MAVEN_ARGS`, then in
  `.mvn/maven.config`, else `~/.m2/settings.xml`) merged over the global settings (`-gs`
  / `--global-settings` likewise, else `conf/settings.xml` of the Maven Wrapper's
  unpacked distribution, of the `mvn` on `PATH`, or, with none there, of `$MAVEN_HOME`
  / `$M2_HOME`), and a `.mvn/settings.xml` the project keeps. `.mvn/maven.config` is
  read as the project's Maven reads it: one argument per line from Maven 3.9 on (so a
  settings path may hold spaces), split on whitespace before; the Maven Wrapper's
  release decides, and without a wrapper both readings are weighed. The matching is
  Maven's own: a mirror whose `<mirrorOf>` names the repository's id, alone or in a list
  (`central,socket-patch-<uuid>`), was written for that repository and is not a reason
  to skip; a mirror with no `<id>` counts under Maven's default id; `external:http:*` (the blocker Maven ships) never matches the
  HTTPS Socket repository; `<mirrorOfLayouts>` is honoured. **Only the scanning
  machine's settings are known.** A build machine with another `settings.xml` (a CI
  image, a colleague's laptop) is not seen: a project wired here still fails there
  behind a mirror that takes every repository, and a project skipped here may have built
  there. The in-memory engine (a Socket-opened pull request) reads no settings at all.
  A project an earlier scan wired is left as it is and reported the same way, and is no
  longer counted as redirected or attested by that scan's `--vex`. Its warning also says
  that the earlier wiring is still in the poms, that a build behind the mirror fails on
  it, and how to take it out (`socket-patch rollback <purl>`). The skip is only for
  a patch that would get the repository: one the scan would not wire anyway (the build
  selects another version) is reported under its own reason.
* **Gradle (hosted Maven).** Gradle builds get automated wiring, not a pasted snippet:
  an owned settings script pins the suffixed version, every lock file is rewritten,
  and a tripwire fails the build if the base version still resolves. See
  [Gradle](#gradle) for the rules and refusals; `redirect_gradle_manual_snippet` now
  appears only beside a refusal.
* **Other copies of a patched class (Maven).** A patch replaces a class in one jar. The
  JVM can load the same class from other places, and only one of them is checked:
  * **Multi-release jars: checked.** A jar whose manifest says `Multi-Release: true`
    may hold a class once more per Java release, under `META-INF/versions/<n>/`, and a
    Java runtime of release `<n>` or later loads that copy instead of the base one
    (`log4j-api` and `h2` ship such jars). When a patch changes `a/B.class` and the jar
    also holds `META-INF/versions/9/a/B.class`, that copy must be one the patch lists,
    or hold the patched bytes. Otherwise the patched class is in the jar while Java 9
    and later still run the old code, and socket-patch says so wherever a command
    reads the jar, under one code, `multi_release_unpatched_copy`, naming the jar, the
    class and the copy:
    * agent mode: the jar is patched and stays patched, and `apply` reports the patch
      as incomplete and exits 1 (`apply --check` reports the same as drift);
    * vendored mode: the jar is vendored, with a `vendor_jvm_degraded` warning
      (`reason: multi_release_unpatched_copy`), exit 0;
    * hosted mode: nothing is said when the pin is written, because hosted mode
      never downloads or reads the jar;
    * `vex` writes no statement for the package wherever it reads such a jar, since
      a statement would say the vulnerable code cannot run. It reads the installed
      jar of an agent-mode patch and the committed jar of a vendored one (that one
      under `--no-verify` too). For a hosted pin it reads the jar only where a build
      has left it: the suffixed version in the Maven local repository, in a Gradle
      cache or in a hosted sbt build's download directory.

    That leaves hosted mode with a gap, and it is the one hosted mode already has
    for every other kind of evidence: a hosted pin whose jar no local cache holds
    is attested from the pin alone. So `vex` on a checkout that has not built yet
    writes `not_affected` for a patch whose jar has such a copy, and so does the
    `--vex` of the `scan --mode hosted` run that writes or confirms the pin, even
    when a cache holds the jar: that run attests what it just pinned without
    reading anything. Run `vex` on a machine that has built the project to have
    the jar judged. `--no-verify` reads no installed or downloaded jar in any
    mode.

    Nothing is undone or refused: the base class is patched, which is what a Java 8
    runtime loads. Running the command again does not clear it. It takes a patch that
    lists the versioned copy, and the patch service is expected to publish patches
    that do; this check is how the CLI notices one that does not. The rules are the
    JDK's: the copies count only with `Multi-Release: true` in the main section of
    the manifest (any letter case; any other value, or no such attribute, and the
    entries under `META-INF/versions/` are never read), only under exactly
    `META-INF/versions/<n>/` with a plain decimal `<n>`, and never for a name under
    `META-INF/`. `<n>` counts from 8: the specification starts at 9, but JDK 17 and
    later also load a copy under `META-INF/versions/8/`. A manifest that cannot be
    read, in a jar that holds such a copy, is reported the same way (the copy may be
    live). A record that replaces the jar file whole lists no classes, so nothing is
    looked for in its jar.
  * **Jars nested in an application archive: not detected.** A Spring Boot executable
    jar keeps its dependencies under `BOOT-INF/lib/`, and a war under `WEB-INF/lib/`.
    socket-patch patches the dependency your build resolves (in the local repository,
    the Gradle cache or the vendored tree), so an archive built after the patch
    holds the patched jar. An archive built before it, or one you only download,
    still holds the old jar, and nothing here reads inside such archives or reports
    them. Rebuild the application after patching.
  * **Shaded, relocated or repackaged copies: not detected.** An uber jar or a
    library that shades another one holds a copy of its classes, often under a
    renamed package (`com.example.shaded.org.apache…`). That copy belongs to another
    artifact with other coordinates, and a patch for the original does not reach it,
    nor is it reported. When the shading happens in your own build (the Maven Shade
    or Gradle Shadow plugin), the plugin takes the jar the build resolves, so a build
    that runs after the patch shades the patched jar.
* **NuGet locked mode (hosted + vendored).** With a `packages.lock.json` and
  `dotnet restore --locked-mode`, the rewritten `contentHash` pins the patched `.nupkg` —
  a tampered or wrong package fails restore with `NU1403`. Without a lockfile there is no
  client-side content pin (vendored surfaces this as a `vendor_nuget_no_lockfile`
  warning; the feed + source mapping still force the patched copy).

* **NuGet package signatures.** The server constructs the patched `.nupkg` and removes invalidated upstream signatures. The CLI verifies and stores the served archive without repacking it. Vendoring uses a folder feed with source mapping; installations requiring signed packages need an appropriate server artifact and signing policy.

* **NuGet agent mode: rebuild after `apply`.** Agent mode patches a package where NuGet
  restored it (the global packages folder, a restore's package folder, a
  packages.config folder). A .NET application does not run from there: the build copies
  each referenced assembly into the project's output (`bin/<Configuration>/<tfm>/`, a
  publish directory), and that copy is what gets loaded. A project built before `apply`
  keeps running the unpatched assembly until it is built again, and after `rollback` it
  keeps the patched one. `apply` and `rollback` look for such copies and warn
  (`nuget_stale_output_copies`), naming each one:

  ```
  Warning: pkg:nuget/Newtonsoft.Json@13.0.3: 2 copies of Newtonsoft.Json.dll under this
  project's bin and publish directories still hold the unpatched file:
  bin/Release/net8.0/Newtonsoft.Json.dll, bin/Release/net8.0/publish/Newtonsoft.Json.dll. …
  ```

  `dotnet build` and `dotnet publish` copy the patched file again on their own (they
  copy a referenced file whose size or timestamp differs from the output's copy, and a
  patched file is written new), but only into the output they write: a `dotnet build` of
  the Debug configuration leaves a Release build and a publish directory as they were.
  Rebuild or republish each output the warning lists, or delete it. The warning repeats
  on later runs until none is left, and it never changes the exit code.

  The search covers directories named `bin` or `publish` under the project (`--cwd`),
  the SDK's `artifacts/` layout included. It does not evaluate project files, so output
  written elsewhere (`OutputPath`, `PublishDir`, `dotnet publish -o /some/where`) is not
  seen, and neither is an assembly inside a single-file bundle or one a build rewrote
  (trimmed, ReadyToRun-compiled): rebuild those too. A `--global` run has no project and
  searches nothing. The cleanest order is restore, `apply`, then build, as in CI on a
  fresh checkout, where there is no earlier output to go stale.

  The search is bounded (10,000 project directories, searched breadth-first with each
  directory's own `bin` and `publish` first, 10,000 directories inside output trees and
  512 same-named files). In a repository large enough to reach a limit it says that it
  stopped and names the first directories it did not search: a limit is never reached
  silently.

  When a newer patch replaces the one a project was built from, the output still holds
  the replaced patch's file. The run that makes the replacement names those copies too,
  as holding `the file this run replaced in the package`.

* **NuGet agent mode: assembly signatures.** A patch replaces a compiled assembly, and a
  signature only fits the bytes it was made for. When the original was strong-name
  signed or Authenticode signed and the patched file carries no valid signature of that
  kind, `apply` says so once per package (`nuget_assembly_signature_invalidated`, a
  `Note:` line; a `sidecars[]` record under `--json`). Whether it matters depends on
  where the assembly runs:

  | Signature | Where it is checked |
  |---|---|
  | Strong name | .NET 5+ and .NET Core never validate it. .NET Framework skips validation by default for a fully signed assembly that a full-trust application loads from its own directory (the strong-name bypass); it validates where the bypass is turned off (`AllowStrongNameBypass`, `bypassTrustedAppStrongNames`) or does not apply (partial trust, a delay-signed assembly, one loaded from outside the application directory), and it checks an assembly's integrity when it is added to the Global Assembly Cache. |
  | Authenticode | Where a policy or a tool verifies publisher signatures: App Control for Business (WDAC) signer rules, AppLocker publisher rules, `signtool verify`. |

  The check compares the original file with the patched one; it does not verify a
  signature. A patched assembly that carries a different signature was signed again by
  whoever built it and is not reported.

## Bazel workspaces: NuGet

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

rules_csharp's `nuget.from_lock` tag (in `MODULE.bazel`) downloads every package of a
`packages.lock.json` and fails the build on a file that does not match the lock's `contentHash`.
All the `nuget.from_lock` tags of a workspace make one hub (rules_csharp 0.5.0):

- It has one list of package sources, which it asks before nuget.org. Each tag in turn puts
  its `feeds` in the place of that list, and then the sources of the `nuget.config` it names
  as `nuget_config`. So the last tag that has either decides.
- It holds a package to the `contentHash` of the first lock that names it.

Hosted mode re-pins the `contentHash` of a patched package in the project's locks and names the
Socket source of the patch in the project's `nuget.config`. A hub that reads a re-pinned lock
and not that file downloads the upstream package and refuses it. A hub that reads the file and
has the package from a lock the run did not re-pin downloads the patched package and refuses
that. Either way the next `bazel build` fails with "the downloaded package does not match its
contentHash in packages.lock.json".

So `scan --mode hosted` and `get --mode hosted` read the tags, and write nothing for a NuGet
package that the hub would not take: no `nuget.config`, no re-pinned lock. The package is
`skipped` (`redirect_unconfirmed`), the run exits 0 as for any other package hosted mode does
not pin, and one warning per package names the tag by its file and line and the way on.

### The hub does not read the config

`redirect_bazel_nuget_config_undeclared`. The common case is a tag that names no
`nuget_config`, and the warning names the attribute to put on it:

```starlark
nuget.from_lock(
    nuget_config = "//:nuget.config",
    packages_lock_json = "//:packages.lock.json",
)
```

With the attribute, the same command names the Socket source in that `nuget.config`, which it
creates where the project has none, and re-pins the lock, and the next build takes the patched
package from the Socket source (rules_csharp 0.5.0 on Bazel 9.3.2, 8.8.2 and 7.7.2). That
build updates `MODULE.bazel.lock`, which records the two files: commit all three with
`MODULE.bazel`. The label is the one of the project's own config, in the package of the lock's
label: the file of NuGet's spellings (`nuget.config`, `NuGet.config`, `NuGet.Config`) that the
project directory holds, as the directory spells it, or `nuget.config` where it holds none.
Where the tag does not name its lock as a label in a plain string, or the config lies outside
the package of that label, the warning names the file and leaves the label to you.

The other cases, each with its own way on in the warning:

- **The tag that decides names another file.** Where that file is a NuGet config in a directory
  above the project, as with one `nuget.config` for several projects, run the command in that
  directory (`--cwd`): hosted mode then writes the file the tag reads. Otherwise put the
  attribute on that tag and name in the project's config the package sources of the other file
  that the build needs, because the hub takes its sources from one file.
- **The tag that decides has `feeds` and no `nuget_config`.** Put the attribute on it and name
  its feeds in the project's config: the sources of a `nuget_config` stand in the place of
  `feeds`.
- **A tag has `feeds`, and the config names no package source.** A config without a source
  leaves the `feeds` of the tags as they are; the first source in it takes their place. So
  hosted mode does not name the Socket source there until the config names those feeds: name
  them and run the command again.
- **A tag is not written out:** it stands in a comprehension or a condition, passes `**`, or
  has a `nuget_config` that is a constant or an expression. socket-patch evaluates nothing, so
  it cannot tell which file the hub reads, and a build that may break outranks a patch that is
  missed and explained. Write the tag as a call of its own, with the attribute in a plain
  string.

### Another lock holds the package

`redirect_bazel_nuget_lock_not_repinned`. A hosted run re-pins the locks of the projects in the
directory it runs in. Where another tag reads a lock outside that run which holds the package
at the same version with another `contentHash`, and the hub reads that lock first, the hub
would hold the patched package to the upstream `contentHash`. Hosted mode then writes nothing
for the package and names the tag and the lock. Run the command in a directory above both
locks (`--cwd`) that holds a solution file or a `nuget.config`, which is what makes hosted mode
look for projects below it: there it re-pins the lock of every project. Where the tags are in
more than one file their order is not known, and such a lock stands against the pin wherever
its tag is; a lock that cannot be read counts as one that holds the package. So does the lock
of a tag that does not name it as a label in a plain string, beside a tag that names a lock of
the project: the warning says to write that label out.

### What is read, and what is not

The tags are read from the checkout: the root `MODULE.bazel` and the files it includes, under
whatever name the file gives the `nuget` extension of `rules_csharp`, and the locks the tags
name. Nothing is evaluated and no Bazel is run.

- **Nothing changes** for a project in no Bazel workspace (the rule is under
  [Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)), for one that restores
  into no lock file, and for one whose locks no `nuget.from_lock` call names, which Bazel does
  not build. A tag whose `packages_lock_json` is not a label in a plain string may name any
  lock, and counts as one that names the project's where no tag names a lock of the project.
  Nothing changes either for a package that no lock of the project which a tag reads holds:
  the hub does not build it from this project.
- **Hosted mode writes** when every `nuget.from_lock` is a call of its own and the last one
  that has a `nuget_config` or `feeds` names the project's config as a label in a plain string
  (`//:nuget.config`, `@//:nuget.config`, or with the root module's own name; in another case
  too, unless the directory holds both spellings, or one that is not NuGet's on a disk that
  does not fold case, beside which hosted mode writes a file of its own). Where the tags are
  in more than one file,
  every tag that has either must name the config. A tag that reads another lock and names the
  config serves, unless its lock holds the package as above.
- **A part of `MODULE.bazel` that socket-patch cannot read** (a `bazel_dep` whose name is an
  expression, an `include` it cannot follow) can hide a tag and changes nothing else: where
  the tags that are read show that the hub reads the config, hosted mode writes.
- **Not seen:** a tag of another Bazel module, whose sources and locks the hub takes as well; a
  tag that an unreadable part of `MODULE.bazel` hides; a lock in another repository; what the
  command line or an rc file tells Bazel; and what a directory of `local_package_dirs` holds.
  The hub asks those directories before every source, so with the upstream package in one the
  build fails on a re-pinned lock (measured on Bazel 9.3.2). The warning says so in a workspace
  that has the attribute; where the tags show that the hub reads the config, hosted mode
  writes as it does without Bazel.
- **Not covered:** a release of rules_csharp after 0.5.0 that gives each `name` of
  `nuget.from_lock` a hub of its own, where the two rules above hold per name and the tags are
  still read as one hub; a Bazel workspace below the directory of the run, whose tags are not
  read while the locks of its projects are re-pinned with the others; a project below the root
  of a workspace that is in no git checkout, because a workspace is looked for only up to the
  root of the project's checkout; and a project whose own locks no tag reads while a tag names
  its `nuget.config` and reads another lock that holds the package. Hosted mode writes in each
  as it does without Bazel.
- A pin that an earlier release wrote in such a workspace stays in the two files: `socket-patch
  rollback` takes it out, and the attribute makes the build read it.
- **A package of the project is vendored.** The block of vendored mode (below) is the hub's
  last tag, and its `feeds` stand in the place of the config's sources. Hosted mode then
  writes nothing for another package of the project and says so: vendor that package too, or
  take the vendored ones out and run the command again.

### Vendored mode under a rules_csharp hub

Vendored mode commits the patched package under `.socket/vendor/nuget/<uuid>/`, names that
folder as a package source in `nuget.config`, and re-pins the lock. NuGet takes a folder as a
source. The hub reads the same line as the URL of a feed: after a vendored run that exited 0,
the next `bazel build` crashed Bazel 9.3.2 in the module extension and failed on 8.8.2 and
7.7.2 with `Bad URL: .socket/vendor/nuget/...`.

So in the root of a Bazel workspace whose `nuget.from_lock` reads the project's lock, `scan
--mode vendored`, `get --mode vendored` and `vendor` write three things differently:

- The package lies where a feed of the hub has one:
  `.socket/vendor/nuget/<uuid>/<id>/<version>/<id>.<version>.nupkg`, with the id in lower case.
  It is the one copy.
- `nuget.config` names that directory, `.socket/vendor/nuget/<uuid>/<id>/<version>`, so
  `dotnet restore` outside Bazel takes the same file.
- One block is appended to the root `MODULE.bazel`, after one blank line:

```starlark
# >>> socket-patch: NuGet patches for Bazel (managed block: socket-patch writes and removes it) >>>
socket_patch_nuget = use_extension("@rules_csharp//csharp:extensions.bzl", "nuget")
socket_patch_nuget.from_lock(
    feeds = [
        "file:.socket/vendor/nuget/<uuid>",
        "https://api.nuget.org/v3/index.json",
    ],
    packages_lock_json = "//:packages.lock.json",
)
# <<< socket-patch <<<
```

The block is a second `nuget.from_lock` of the same hub, after every tag of yours, so its
`feeds` are the ones the hub asks: first the folder of each vendored patch, which Bazel reads
from the root of the workspace, then the sources the hub had without the block (those of your
tag's `nuget_config`, or else its `feeds`). It carries the label of your `use_extension`, your
`packages_lock_json`, and your hub's `name` where the tag gives one. No call of yours is
edited, and nothing is written to `.bazelrc` or `.bazelignore`: the folder holds no BUILD
file, and `bazel query //...` lists what it listed.

The build then takes the committed package and asks no host for it: with the patch host
unreachable, from a new output base, with the package in no repository cache (rules_csharp
0.5.0 on Bazel 9.3.2, 8.8.2 and 7.7.2). A committed package that is changed or missing fails
the build, over the lock's `contentHash` or the sha256 that `MODULE.bazel.lock` records; it is
never replaced by the upstream package. The one exception is a machine whose repository cache
holds the package under the sha256 that `MODULE.bazel.lock` records: Bazel builds the cached
file there, which is the patched one, and does not read the folder. `vendor --check` catches a
changed or missing copy on every machine. Commit `.socket/vendor`, `nuget.config`, the lock
and `MODULE.bazel` together.

`vendor --revert`, `rollback` and `remove` take the folder of a patch out of the block, and
the block goes with its last folder: `MODULE.bazel` is then byte for byte what it was. With
one vendored patch every other file is too. With several, `nuget.config` can keep the source
mapping that the first of them created, as it does without Bazel: `vendor --revert` and
`rollback` leave it, and so does `remove` in the order the patches were vendored.

A block that was changed by hand is not taken out, and then nothing is: the three commands
fail (`revert_failed`, `vendor_revert_failed`), name the line of the block and leave every
file as it is. With the lock restored beside such a block, the hub would hold the committed
package to the upstream `contentHash` and the build would fail. Put the block back as
socket-patch wrote it, or delete it, and run the command again.

A `nuget.config` that was written anew since the vendored run, and still names the folder, is
left as it is with a warning (`vendor_lock_entry_drifted`), as without Bazel. Its lock pin and
its package stay with it, and so does the block: the hub takes the package through the block
alone, and `dotnet restore` and the Bazel build both keep the patched package.

`vendor --check`, `list` and `vex` see the package as any vendored NuGet package. A later
vendored run keeps the block in step with your tag: a source you add to `nuget.config`
reaches the hub once socket-patch has run again. A later patch of the same package takes the
place of the earlier one's folder in the block.

**Where it declines.** The block is written only where the checkout shows that it works.
Elsewhere every command that would vendor the package reports it `failed` with
`vendor_nuget_bazel_workspace` and exits 1; it downloads nothing and writes nothing, and a
package that is pinned hosted stays pinned. With `--dry-run`, `scan` and `get` list the package
and exit 0. The message names the reason, with the file and line where there is one, and
`--mode hosted`. The reasons:

- The project is not the root of its Bazel workspace, or another Bazel workspace lies above
  it in the checkout.
- The workspace has more than one `nuget.from_lock`, or socket-patch cannot read with
  certainty which tags it has.
- The tag is not a call of its own with every argument written out, or it is called on a
  `use_extension` that is isolated or a dev dependency.
- The tag has `local_package_dirs`: the hub asks those directories before every feed, and
  with the upstream package in one the build fails on the re-pinned lock. Or it has `netrc`
  or `auth_patterns`, which the block was not built with.
- Its `nuget_config` cannot be read, or a package source cannot stand in a string.
- The tag has `feeds` and names a `nuget_config` that has no package source. Vendored mode
  names its folder in that file, and rules_csharp takes the sources of a `nuget_config` in
  place of `feeds`: a later run would write the block without those feeds. Name the feeds in
  the file.
- `MODULE.bazel.lock` does not show that Bazel selected rules_csharp 0.5.0. Build once, so
  that Bazel writes its lock.
- The checkout does not name Bazel 9.3.2, 8.8.2 or 7.7.2 in `.bazelversion` or `.bazeliskrc`.
  The block rests on Bazel reading a relative `file:` URL from the root of the workspace,
  which Bazel does not document, and Bazel 9.1.0 has other code for such a URL than its
  neighbours. So no other release is taken, and a checkout that names none is declined.
- An rc file of the checkout names `--repository_disable_download` or `--vendor_dir`, or a
  directory at the root is a vendor directory of Bazel's (it holds `VENDOR.bazel`).
- An rc file of the checkout names a remote downloader (`--experimental_remote_downloader`),
  which takes no `file:` feed. By Bazel's source, 7.7.2 hands it the folder, which it cannot
  read, and 8.8.2 and 9.3.2 download every package of the lock without it. That is read and
  not built.
- `MODULE.bazel` is a symbolic link, or its block was changed by hand.
- `MODULE.bazel` holds the block, and the `nuget.from_lock` it was written beside is gone.
  The block is a `nuget.from_lock` of the hub itself: it still hands the lock to
  rules_csharp, with the folders of the packages vendored before as its feeds, and a package
  vendored now would not be among them. Put the tag back, or take the vendored packages out
  with `socket-patch vendor --revert`, and run the command again.
- No tag that reads the lock is found, and one may be hidden. `MODULE.bazel`, or a file it
  includes, is there and is not read as a whole: a link that leads out of the workspace, a
  file over 1 MiB, one that is not UTF-8 or cannot be parsed, an `include` that is not
  followed. Or the workspace names rules_csharp, and a part of those files cannot be read
  with certainty: an `include` of a file that does not exist, a use of the extension that is
  no call of a tag. A hub that such a part declares does not get the package, and its build
  fails: on the upstream package, which no longer matches the re-pinned lock, or on the
  folder that `nuget.config` names, which it reads as a URL. The message names what could
  not be read.
- A lock spells the package's version otherwise than NuGet writes it (`1.2.3.0` for `1.2.3`).
  The hub asks its feeds for the version as the lock spells it, and the folder of the patch
  holds the version as `dotnet restore` writes it. Run `dotnet restore`, which rewrites the
  lock.

`--allow-vendored-in-bazel` (or `SOCKET_ALLOW_VENDORED_IN_BAZEL=1`) lifts the decline. The
package is then vendored as in a project without Bazel, which the hub does not take: that is
for a project whose lock a tag names and which Bazel does not build. A package that was
vendored that way, or by an earlier release, stays as it is on later runs, without a block;
`vendor --revert` and a new vendored run give it the layout above.

Nothing changes for a NuGet project in no Bazel workspace, and for one whose locks neither a
`nuget.from_lock` nor the block reads, where no tag can be hidden: the package lies in the
folder of the patch, and no line of `MODULE.bazel` is written. That includes a workspace that
does not name rules_csharp and whose files are all read as a whole: a part of them that
cannot be read with certainty is then about no hub. For a project that Bazel does not build
and that is declined all the same, pass `--allow-vendored-in-bazel`, or set
[`SOCKET_NO_BAZEL`](#bazel-workspaces-a-project-that-bazel-does-not-build).

**Limits.**

- The block works in the root module only. In a workspace that depends on this one as a
  module, Bazel reads the folder from the other root and the build fails. Hosted mode works
  there.
- A module this workspace depends on may have a `nuget.from_lock` of its own with
  `nuget_config` or `feeds`. The hub takes that tag after the block and drops the block's
  feeds, and the build fails on the re-pinned lock. Hosted mode fails the same way there.
- A build with `--nofetch` in an output base that built the unpatched project, and a build
  from a vendor directory made before the patch (`--vendor_dir` with `--nofetch`), build the
  unpatched package and exit 0, with a warning of Bazel's. Such a build still rewrites
  `MODULE.bazel.lock` to the pins of the patched package. Fetch again, or run `bazel vendor`
  again. socket-patch sees `--vendor_dir` and `--repository_disable_download` in an rc file
  and a vendor directory at the root of the workspace; it does not see `--nofetch`, in an rc
  file or on a command line.
- A checkout that is deleted and made again at the same path under a running Bazel server
  does not find the committed package until the server has restarted (`bazel shutdown`). The
  build fails; it does not take the upstream package.
- `MODULE.bazel.lock` is stale right after the run, as after a hosted run: a build with
  `--lockfile_mode=error` fails until a build that may update the lock has run and the lock
  is committed. That build needs a registry for the other packages and no patch host.
- When the module extension runs, Bazel prints three `WARNING: Download from file:...` lines
  for every other package of the lock, which the folder does not hold, for each vendored
  patch.
- A source you add to `nuget.config` reaches the hub only after socket-patch has run again.
- An earlier release of socket-patch does not know the layout or the block. On a checkout
  that this one vendored, its `vendor --check` fails (`vendor_check_failed`), its vendored
  run writes a second copy of the package in the folder of the patch, and its
  `vendor --revert` exits 0, restores the lock and leaves the block and the package: the Bazel
  build then fails on the lock's `contentHash` (measured on Bazel 9.3.2). Undo with the
  release that vendored.
- Measured on macOS arm64, with packages that carry no signature.

[`e2e_bazel_build/nuget.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/nuget.rs) runs
the vendored flow on a real Bazel: `nuget::vendored_from_lock`.

## Gradle

Gradle builds are part of the `maven` ecosystem: patches are Maven PURLs and every
mode works on Gradle 6.8 or newer with Groovy or Kotlin DSL. The test grid covers
Gradle 6.9.4, 7.6.6, 8.14.3 and 9.8.0 on Linux, macOS and Windows (see
[testing](testing/README.md#gradle)). The machine-readable contract, with every code,
is the "Gradle builds" section of
[CLI_CONTRACT.md](../crates/socket-patch-cli/CLI_CONTRACT.md#gradle-builds-v50).

**Which mode to pick.** Hosted and vendored mode change files you commit, so every
checkout and CI runner builds the patched jar. Agent mode rewrites the Gradle cache
of one machine: it is undone by `--refresh-dependencies`, shared by every build that
uses the same Gradle user home, and refused when the build verifies its
dependencies. Prefer hosted or vendored for Gradle.

### Discovery

`scan` reads Gradle's cache (`<Gradle user home>/caches/modules-2/files-2.1`, plus the
read-only cache in `$GRADLE_RO_DEP_CACHE`) before `~/.m2`. The user home is found the
way Gradle finds it: `-Dgradle.user.home` in `GRADLE_OPTS`, then `GRADLE_USER_HOME`,
then `.gradle` in the account's home directory. On Unix that is the passwd entry, not
`$HOME`; when they differ, scan notes `gradle_user_home_differs`.

`~/.m2` here means the Maven local repository, found the way Maven finds it:
`MAVEN_REPO_LOCAL`, then `-Dmaven.repo.local` in `MAVEN_ARGS` (the command line), in
the project's `.mvn/maven.config`, or in `MAVEN_OPTS`, in that order, then
`<localRepository>` in `~/.m2/settings.xml`, then in the install's `conf/settings.xml`
(`MAVEN_HOME` or `M2_HOME`), then `.m2/repository` in `user.home`. `M2_HOME` itself
never names a local repository. On Windows `user.home` is `USERPROFILE`, not `HOME`.

`.mvn/maven.config` is read only for a Maven build, where Maven itself reads it: a
project with a `pom.xml` and no Gradle or Scala-tool build beside it. A Gradle
build's `mavenLocal()` never reads the file, so a Gradle project below a directory
that holds one keeps the environment's repository. The file is the one Maven's
launcher finds from the project directory: in the nearest directory at or above it
that holds a `.mvn` directory. It is read the way the project's Maven reads it:

- Maven before 3.9 splits the whole file on whitespace and fills in nothing.
- Maven 3.9 and later takes each line as one argument (`#` starts a comment), so a
  value runs to the end of its line, and from 3.9.2 fills in
  `${session.rootDirectory}`, `${session.topDirectory}`, `${user.home}` and
  `${env.NAME}`.

For both, the last `-Dmaven.repo.local=` wins, a placeholder nothing defines stays in
the path as written, and a relative path (an empty one included) is taken from the
project directory, where Maven runs. The Maven Wrapper's version says which reading
applies. Without a wrapper, when the two readings differ, the one whose directory
exists is used. When both exist no repository is guessed at: nothing in `~/.m2` is
scanned or patched and the run warns `maven_local_repository_undetermined`; set
`MAVEN_REPO_LOCAL` to choose. A `--global` run reads no project's config. Maven
before 3.9 does not read `MAVEN_ARGS`; socket-patch reads it whatever Maven is
installed.

This means a project's `.mvn/maven.config` chooses where agent mode writes. It can
point `apply`, `rollback` and `remove` at any directory laid out as a Maven
repository, including one outside the project and outside your home directory, exactly
as it points Maven there when the project is built. In that directory socket-patch
does what it does in `~/.m2`: it replaces a jar that matches the known original of a
patch with the patch service's build of it, rewrites the checksum files beside it
(`.sha1`, `.md5`), and restores both on rollback. Set `MAVEN_REPO_LOCAL` to name the
repository yourself, whatever the project's config says.

A Gradle-only build reads `~/.m2` only through `mavenLocal()`. Scan looks for it in
every settings, build, `buildSrc`, included-build, applied and init script, including
the wrapper distribution's `init.d`. Without it, `~/.m2` is not scanned, and modules
found only there are listed in a `gradle_build_ignores_m2` warning. When a script
cannot be read literally, `~/.m2` stays in the scan and scan notes
`gradle_maven_local_undetermined`. In JSON, packages from the Gradle cache carry
`inLock` when the build's lock files were read.

### Agent mode

`apply` patches every copy the build consumes. Gradle keeps one hash directory per
download of a version, and each one holding the patched files is patched. Records
keyed by members inside a jar swap in the patch service's build of the whole jar, so
they need network access (`jvm_agent_service_required` offline). Before the swap the
service's jar is compared with the installed one member by member: everything the
JVM would load outside the patched members and signature files must be identical, or
that copy is left alone (`jvm_agent_service_jar_mismatch`, naming the members). A
signed jar the patch service signed again (a security provider such as Bouncy
Castle's) may also differ in its manifest, as that signing leaves it: digest lines
changed for the patched members and added for the others, and sections added for
entries the manifest did not list. Nothing else of the manifest may differ; the CLI
contract has the rule. Jars
of up to 200,000 entries and 1 GiB inflated are handled; one past that is
`jvm_jar_too_large`. The original is
backed up under `.socket/jvm-originals/` and `rollback` restores from it. A `~/.m2`
jar that another project (or an earlier workspace over a cached `~/.m2`) patched has
no backup in this project: online, `rollback` downloads the original from the
registry and uses it only when it matches the registry's checksum and is the jar the
copy was patched from; otherwise it fails with `jvm_jar_backup_missing` and says how
to recover (roll back from the project that applied the patch, or delete the version
directory so the build downloads the jar again). `rollback`
and `remove` restore every patched writable copy, including a `~/.m2` copy the build
no longer reads (an earlier apply patched it while `mavenLocal()` was declared).
Such a copy never fails the run: one another build re-patched or rebuilt, or whose
original this project never backed up, is left as it is with
`gradle_m2_copy_not_restored`.
Guards:

- `gradle/verification-metadata.xml` present: refused
  (`gradle_verification_metadata_present`). Gradle would reject the rewritten bytes,
  so use hosted or vendored mode.
- The only copy is in `~/.m2`, which the build never reads: refused
  (`gradle_build_ignores_m2`). Build once so Gradle caches the jar, then apply.
- The only copy is in `~/.m2` and the build declares `mavenLocal()`: patched, with
  the warning `gradle_m2_may_be_unconsumed`. When another repository comes before
  `mavenLocal()`, Gradle downloads the module from it instead; build once and apply
  again.
- **Read-only cache shadowing.** A copy in `$GRADLE_RO_DEP_CACHE` is never written,
  and Gradle may read it first. The writable copies are patched but the run fails
  (`gradle_ro_cache_shadows`). Rebuild the read-only cache from a patched user home.
- A cache copy whose bytes are not the ones the patch was made for is left alone and
  fails the run (`gradle_copy_unexpected_bytes`).
- **Transform-copy staleness.** Gradle keeps derived copies of jars
  (`caches/transforms-*`, `caches/jars-*`, instrumented build-logic jars). One proven
  to come from the unpatched jar fails that copy (`gradle_transform_copy_stale`); one
  that cannot be matched is reported (`gradle_transform_copy_unverified`). Run
  `gradle --stop`, delete the named directories, and apply again.
- **Multi-release jars.** A patched class that the jar also holds under
  `META-INF/versions/<n>/`, without the patch, is what Java `<n>` and later load. The
  jar is patched and left patched, and the patch is reported as incomplete
  (`multi_release_unpatched_copy`, exit 1), in `~/.m2` as in the Gradle cache. Applying
  again does not change it; it takes a patch that lists the versioned copy. See
  **Other copies of a patched class** under
  [Maven & NuGet caveats](#maven--nuget-caveats).
- On Windows a jar held open by a daemon is reported as `gradle_jar_locked_by_daemon`.
  Run `gradle --stop` and retry.

Each patched Gradle copy also gets informational advisories:
`gradle_refresh_reverts` (`--refresh-dependencies` downloads a fresh, unpatched copy;
apply again), `gradle_daemon_stale` (a running daemon may still hold the old classes)
and `gradle_global_cache_shared` (every build of that user home sees the patch).

### Hosted mode

`scan --mode hosted` pins the patched jar at its Socket-only
`<version>-socket.<hex8>` version and writes, for you to commit:

- `.socket/gradle/socket-patch.hosted.settings.gradle`, an owned script whose bytes
  change only with a CLI release, and its data, `.socket/gradle/hosted-index.tsv`;
- one `apply from` line in every settings file of the checkout's builds: the root,
  `buildSrc` and each literal `includeBuild`. A missing settings file is created and
  marked so that `rollback` deletes only files it created;
- every `gradle.lockfile`, `buildscript-gradle.lockfile` and legacy
  `gradle/dependency-locks/*.lockfile` entry of the patched GA, moved to the suffixed
  version;
- the suffixed component in an existing `gradle/verification-metadata.xml`.

The script routes the suffixed version to the Socket repository only
(`exclusiveContent`). It substitutes every request that would select the patched base
version, including transitive requests, ranges, dynamic (`1.+`) and rich versions. It
rejects other versions at or below the base and fails the build if one still
resolves. It also checks the jar's sha256. A request whose selector does not admit the
base (an explicit newer version, a lock or `strictly` above the base, a transitive
bump) is left alone, so a version *above* the base still resolves and an upstream fix
is never downgraded. `vex` withholds the statement when a lock file records such a
version (`vex_gradle_lock_above_base`), while `list`, `rollback` and `remove` still
find the pin; without dependency locking it judges the installed suffixed copies. A
dynamic or range selector that admits the base is pinned like a lock: it keeps
resolving the patched version after a newer upstream release appears
(`redirect_gradle_dynamic_selector_pinned`); declare the newer version to move past
the patch. A `latest.release` / `latest.integration` request is refused
(`redirect_gradle_latest_selector`): the script cannot rewrite it, and with every
upstream version at or below the base rejected it would not resolve until upstream
ships a newer release. The apply line carries a digest of the index, so a changed pin set
invalidates the configuration cache.

**Detached configurations.** Every project and buildscript configuration is pinned.
Configurations a plugin creates with `configurations.detachedConfiguration` are not
reached and may resolve the upstream version. Every hosted run says so
(`redirect_gradle_detached_configs_unguarded`).

**Gradle module metadata.** When the Socket repository serves a suffixed `.module`,
the wiring uses it silently. A deployment that does not serve one warns
`redirect_gradle_module_metadata_unavailable`; Gradle then resolves the suffixed pom,
so variants and capabilities that only the upstream `.module` declares are not
applied.

A dep is refused, with nothing written for it, when the build is outside what the
script can pin: a wrapper below 6.8, Android or Kotlin Multiplatform plugins, an
`includeBuild` the CLI cannot follow, a custom `lockFile`, the GA on a
settings-script classpath (declared, or in a `settings-gradle.lockfile`), a
classifier declaration, a `latest.*` request, a `strictly` constraint admitting only
versions below the base, a user `exclusiveContent` rule claiming the group, a lock entry below the base
(re-lock first), a GA that is vendored, or a grant that serves the original
coordinates. Each refusal has its own `redirect_gradle_*` code and is followed by
`redirect_gradle_manual_snippet`, a paste-able snippet in the build's DSL that applies
the owned script's rules (it adds no dependency, and versions above the base still
resolve). The snippet reads the granted Maven registry URL from the Gradle property
`socketPatchRepo_<patch UUID>`, replacing hyphens in the UUID with underscores.
Set this property in your user Gradle home's `gradle.properties`. In CI, supply it
as a masked `ORG_GRADLE_PROJECT_socketPatchRepo_<patch UUID>` environment variable.
Set the property before resolving the patch, including during IDE sync.
Gradle can retain the old URL in its configuration cache after the property
changes or disappears. Invalidate the cache when rotating or removing a grant.
A same-version grant only routes the request to the patch repository. The
resolved version cannot prove the build used the patched artifact.
When settings enforce central repositories, put the snippet's `repositories` block
inside `dependencyResolutionManagement` in `settings.gradle` or `settings.gradle.kts`.
Keep the `configurations` block, if present, in each consuming project's build script.

Use the same patch API as the scan. POST `{"uuids":["<patch UUID>"]}` to
`/v0/orgs/<slug>/patches/package?capabilities=file-modes` with your organization's
credentials. For public patches, POST to `/patch/package?capabilities=file-modes`
on the public proxy without credentials. Use the full
`results[<patch UUID>].registryOverride.indexUrl` from the granted Maven response.
Keep the URL private. Gradle can include it in dependency resolution errors, so
mask the grant in build logs before sharing them.

`rollback` and `remove` restore without the network, using only the index. `list`,
`vex` and the other readers re-run the planner's build-level checks, so a build changed
after the scan in a way the pin cannot reach (a settings-classpath declaration, an
`includeBuild` the CLI cannot follow, …) stops attesting. A vendored Gradle package is
taken over only when the hosted planner would accept it. Otherwise it keeps its
vendored patch.

### Vendored mode

See [JVM vendoring](design/maven-vendoring.md#gradle). In short: the original GAV is
committed under `.socket/vendor/gradle/`, a settings script serves it with
`exclusiveContent` and verifies its sha256, and lock files and build scripts stay
unchanged. Run it from the build root: a subproject directory is refused
(`not_build_root`). A root with both `pom.xml` and a Gradle build wires both.
Classifier jars a build declares are vendored too, and a derived `maven-metadata.xml`
keeps ranges on the vendored version. Existing pgp-only verification entries, and the
classifier jars the tree serves, get a checksum. Refusals use `vendor_jvm_shape_unsupported` /
`vendor_jvm_upstream_unavailable`, and partial wiring uses `vendor_jvm_degraded`
(VEX withheld). Each detail starts with `reason: <reason>:`. One such reason is not
about wiring: `multi_release_unpatched_copy`, for a vendored jar that holds a patched
class again under `META-INF/versions/<n>/` without the patch (in a Maven, sbt or
scala-cli build as well). The tree root owns a
`.gitignore` (`!*`) so a `*.jar` rule (GitHub's stock Java.gitignore) cannot drop the
vendored jars from the commit; a rule that ignores `.socket/` itself is refused
(`vendor_artifact_gitignored`) before anything is written.

In a Bazel workspace whose rules_jvm_external hub builds the artifact from a lock, vendored
mode also commits the jar for that hub, and it is the only thing it does in a checkout that
has no Maven, Gradle, sbt or scala-cli build: see
[Bazel workspaces: Maven](#bazel-workspaces-maven).

### VEX

`vex` re-hashes every copy a build may load: the `~/.m2` copies it reads, every
Gradle hash directory, and the suffixed copies of a hosted pin. A derived copy proven
to come from the unpatched jar, or an older one that does not match the patched jar,
withholds the statement (`vex_gradle_unpatched_copy`). A derived-cache walk cut short
on a very large cache warns `vex_gradle_derived_cache_unchecked` and does not
withhold; a derived-cache check that does not finish at all withholds the statement
(`vex_gradle_derived_cache_check_failed`). A multi-release jar that holds a patched
class again under `META-INF/versions/<n>/`, without the patch, withholds it too
(`multi_release_unpatched_copy`) wherever `vex` reads the jar: the installed jar in
agent mode, the committed jar of a vendored tree, and the suffixed jar of a hosted
pin once a build has downloaded it into a cache `vex` reads. A hosted pin whose jar
is in no such cache, and the pins that the `--vex` of a `scan --mode hosted` run
wrote or confirmed, are attested from the pin without the jar being read (see
**Other copies of a patched class** under
[Maven & NuGet caveats](#maven--nuget-caveats)).

## Scala build tools: sbt, Mill, scala-cli

sbt, Mill and scala-cli resolve `pkg:maven` artifacts, so they are build shapes
inside the `maven` ecosystem, not an ecosystem of their own: `--ecosystems maven`
covers them, and their PURLs, rollout budgets and ledgers are Maven's. A root
holding `build.sbt`, `build.mill`, `build.mill.yaml`, `build.sc` or
`project.scala` counts as a Maven project for discovery. Design, probes and the
exact generated bytes: [sbt, Mill and scala-cli support](design/sbt-support.md);
the tested versions: [sbt compatibility](testing/sbt-compatibility.md).

| Tool | Agent | Hosted | Vendored |
|---|---|---|---|
| sbt 0.13.18 – 1.2 (Ivy) | Ivy cache | `socket-patch.sbt` | `socket-patch-vendor.sbt` + suffixed tree |
| sbt 1.3 – 1.13, 2.0 (Coursier) | Coursier cache | `socket-patch.sbt` | `socket-patch-vendor.sbt` + suffixed tree |
| sbt older than 0.13.18 | Ivy cache (untested) | refused (`redirect_sbt_unsupported_version`) | refused (`vendor_sbt_unsupported_version`) |
| Mill 0.11 – 1.x | Coursier cache | snippet | not wired |
| scala-cli, directory build | Coursier cache | snippet | owned files + same-GAV tree |
| scala-cli, single file | Coursier cache | snippet | pass the tree with `-r` (below) |

Tested: sbt 0.13.18, 1.2.8, 1.3.13, 1.9.9, 1.13.0 and 2.0.9 in every sbt mode
(JDK 8 up to 1.3.x, 17 after), Mill 1.1.10 and scala-cli 1.17.1. sbt 2.1 and
later is wired with a `*_version_untested` warning.

### Agent mode: Coursier and Ivy caches

Agent mode patches the shared caches the tools resolve into, next to `~/.m2`
(only for an sbt, Mill or scala-cli project: a Maven or Gradle project keeps
crawling `~/.m2` alone; `--global` crawls every cache):

- **Coursier** (sbt 1.3+, sbt 2, Mill, scala-cli): `$COURSIER_CACHE`, a
  `-Dcoursier.cache=` in `JAVA_OPTS` / `SBT_OPTS` / `.jvmopts` / `.sbtopts`,
  `-Dsbt.coursier.home`, then the OS default (`~/.cache/coursier/v1`,
  `~/Library/Caches/Coursier/v1`, `%LOCALAPPDATA%\Coursier\cache\v1`).
  Coursier keeps hidden checksum files beside each cached file and silently
  re-downloads a file that disagrees with them, so `apply` and `rollback`
  rewrite them to the new bytes (the envelope's `sidecars[]` lists them).
- **Ivy** (sbt 0.13 – 1.2, or `useCoursier := false`): `-Dsbt.ivy.home` /
  `-Divy.home`, then `~/.ivy2/cache`.

The crawl is not scoped to the build: as with `~/.m2`, every cached GAV is
queried (a Coursier directory holding only the `.pom` of a version it
considered but did not pick is no copy), and a GAV cached in several roots is
patched (and restored) in every one, since the build loads whichever copy its
resolver picks: the same every-copy fan-out as [Gradle](#gradle), and `vex`
re-hashes each copy. An Ivy module's sources jar under `srcs/` is found for a
`?classifier=sources` patch. Every project on
the machine sees the patch. A running sbt server, Bloop or Metals holds the old
classpath: restart it after `apply`. Agent patches are matched as whole jar
files.

### Hosted mode: `socket-patch.sbt`

`scan` (hosted is the default) and `get --mode hosted` wire an sbt build root
(`project/build.properties` naming `sbt.version` 0.13.18 or later) through one
generated root file, `socket-patch.sbt`. No user file is edited. For each
patched GA it:

- forces the Socket-only `<base>-socket.<hex8>` version build-wide with
  `dependencyOverrides`;
- adds a `file:` resolver over the gitignored `.socket/sbt-hosted/maven2/`,
  moved ahead of the default repositories on sbt 0.13 / 1.x, and downloads the
  sha256-pinned jar and pom there on the first sbt load;
- installs a load-time verifier that fails `sbt update` when a project
  resolves another version or a pinned artifact whose bytes are not pinned,
  or declares the GA at a version newer than the patched base (the override
  would otherwise force it back down).

Commit `socket-patch.sbt`. The first load after a fresh checkout needs to reach
the patch server; later loads work offline from the downloaded copies.

A new pin is gated on what sbt itself resolved, read from `target/` (never by
running sbt): **run `sbt update` (for the whole build) before
`socket-patch scan`.** With no evidence, or any project's evidence older than
the build files, nothing is written and the run warns once
(`redirect_sbt_no_resolution_evidence`, `redirect_sbt_resolution_stale`) and
exits 0. A patch whose GA some project
resolves at another version, the Scala runtime, or a build that reassigns
`dependencyOverrides` / `resolvers` (`:=`, `~=`) is refused. Re-runs re-check
existing pins against fresh evidence: after a dependency edit, `sbt update`
then a re-run re-verifies the pin and records the build's new dependency
digest; a build that now declares the GA newer than the patched base is
refused (`redirect_sbt_pin_declared_newer`: roll the patch back, or declare
the base again). `rollback` / `remove` restore the file
offline. `vex` attests a pin that post-wiring evidence verifies, or else from
the copy sbt downloaded into `.socket/sbt-hosted/`, but never one whose bytes
the build provably does not use: a `dependencyOverrides` reassignment, an
`onLoad` reassignment that drops the generated load-time verifier, or
evidence recorded after the wiring that still resolves the base version or other bytes
(`vex_sbt_pin_bypassed`). The full code list is in
[`CLI_CONTRACT.md`](../crates/socket-patch-cli/CLI_CONTRACT.md) (**Hosted
sbt**).

### Vendored mode: `socket-patch-vendor.sbt`

`vendor` / `scan --mode vendored` write the patched jar and its pom into the
committed tree `.socket/vendor/maven2/<g>/<a>/<base>-socket.<hex8>/` and one
generated root file, `socket-patch-vendor.sbt`, which pins every tree file's
sha256, resolves from the tree (ahead of the default repositories on 0.13 /
1.x, so the build resolves the patch with the network down) and forces the
suffixed version. Its load-time check fails the sbt build closed on a tampered
tree or a replaced pin. Commit both (`socket-patch-vendor.sbt` and
`.socket/vendor/`: without the root file the build resolves the unpatched
upstream), then run `sbt update`; the tree carries its own `.gitignore`
(`!*`, so a `*.jar` rule cannot drop the jar) and `.gitattributes`. The same
`sbt update` evidence gate as hosted applies (`vendor_sbt_*` codes; a skip is
reported `skipped`, exit 0). Vendoring over a hosted pin runs the gate before
the hosted pin is restored, so a pin the gate would stop stays hosted. The hosted
and vendored files never pin the same GA. Revert, `rollback`, `vendor --check`
and `repair` cover the generated file and tree.

### scala-cli directory builds (vendored)

A root holding `project.scala` and no `pom.xml`, Gradle or Mill build is a
scala-cli directory build. `vendor` writes only files socket-patch owns: a root
`socket-patch.scala` that includes a guard inside the committed same-GAV tree
`.socket/vendor/coursier/`, plus `.socket/vendor/coursier-index.tsv`. Deleting
the tree fails the build (`File not found`) instead of resolving upstream. The
gate reads scala-cli's Bloop project files under `.scala-build/.bloop/`: run
`scala-cli compile --test .` (with the default Bloop server) first. A build
that declares its own repository (`//> using repository`, `-r`) is refused,
because scala-cli would consult it before the tree; move it to
`COURSIER_REPOSITORIES`, which is consulted after. Windows and project paths
holding `%` or a non-ASCII character are refused.

**Single-file runs** (`scala-cli run main.scala`) ignore the directory wiring.
After vendoring the directory, pass the tree explicitly:
`scala-cli run main.scala -r file://$PWD/.socket/vendor/coursier`.

### Mill

Mill builds get agent mode and, in hosted mode, a paste-able snippet per patch
(`redirect_mill_manual_snippet`): a repository plus the forced suffixed version
(Mill 1.x: `repositories` + `depManagement`, each appended to the module's own
inside `Task { … }`; 0.11 / 0.12: `repositoriesTask` + `.forceVersion()`). Nothing is written. `vendor` does not wire a Mill build: the
only committable mechanism found edits the user's `.mill-jvm-opts` and replaces
the repository list, so it is left as a
[documented manual recipe](design/sbt-support.md#mill-vendored-mode-deferred).

### Limitations

- Pins need fresh `sbt update` evidence for every declared project; a build
  whose project definitions cannot be read statically is skipped
  (`*_resolution_incomplete`).
- `-Dsbt.override.build.repos=true` drops the build's resolvers, so the
  generated file fails the load (warned at wiring time).
- A `build.sbt.lock` (sbt-dependency-lock) is refused; run
  `sbt dependencyLockWrite` after wiring by hand.
- Classified artifacts other than `sources` / `javadoc`, and the Scala runtime
  (`org.scala-lang`), are refused.
- The in-memory hosted engine (GitHub App) has no `target/` evidence, so it
  never wires sbt.
- Vendored sbt VEX attests through the vendor ledger; the generated file alone
  is not a VEX reference. The ledger entry needs the same `target/` evidence
  as a hosted pin, and is omitted as `vex_sbt_resolution_unverified` while
  that evidence does not show the build resolving the pinned bytes: before
  `sbt update` has run since vendoring or since a build source changed,
  while a build source reassigns `dependencyOverrides` / a resolver setting with
  `:=`, `~=` or `--=`, or a `build.sbt.lock` exists, while something forces another
  version, and always for a build whose projects cannot be read statically
  (`projectMatrix`, `crossProject`, a computed `Project(...)`). The note
  names the cause and its remedy.

## Bazel workspaces: what is supported

**Everything socket-patch does differently because a project is in a Bazel workspace is
experimental** (see the [v5 support tiers](#v5-support-tiers)): the modes this section
describes, what `vex` says there, the `.bazelignore` lines, and the refusals and warnings
that only a Bazel workspace brings, also for a project in the workspace that Bazel does not
build. It is new, each ruleset is an integration of its own, and a Bazel build fails late:
a command can exit 0 and the build after it can still fail or take the unpatched package,
in any shape the table below does not list as Supported (the known problems name some). So
what the commands do there, the files they write and the words of their refusals can
change in any v5.x release. After a command, build with Bazel before you commit the result.
None of it applies to a project that is in no Bazel workspace: there socket-patch does what
the rest of this page says.

A Bazel build takes each package from what a ruleset reads in the checkout (a lock, a call in
`MODULE.bazel`), in a repository of Bazel's own, and not from the copies a package manager
installed. So the [matrix at the top](#mode--ecosystem-matrix) does not carry over to a
project that Bazel builds: this table takes its place there. A project that sits in a Bazel
workspace and that Bazel does not build keeps the matrix at the top.

| Ecosystem, and how Bazel takes its packages | Hosted | Vendored | Agent | VEX |
|---|---|---|---|---|
| npm: aspect_rules_js `npm.npm_translate_lock` over a pnpm lock | Supported with `pnpm-workspace.yaml` in the `data` of a hub that runs pnpm 11 or later | Supported | Not supported | Supported |
| PyPI: rules_python `pip.parse` over a requirements file | Supported | Supported with rules_python 2.5.0 | Not supported | Supported |
| Go: gazelle `go_deps.from_file` over `go.mod` | Supported | Supported | Not supported | Supported with a hosted or vendored patch |
| RubyGems: rules_ruby `ruby.bundle_fetch` over `Gemfile.lock` | Supported with no `gem_checksums` on the call, or with one written out in the call that does not name the gem or holds it to the patched gem's sha256 | Supported with the Bazel release named in `.bazelversion` | Not supported | Supported |
| Cargo: rules_rust `crate.from_cargo` over `Cargo.lock` | Supported with `cargo_config` on the hub | Supported | Not supported | Supported |
| NuGet: rules_csharp `nuget.from_lock` over `packages.lock.json` | Supported with `nuget_config` on the tag | Supported with the Bazel release in `.bazelversion` | Not supported | Supported; for a hosted patch, with no restored copy on the machine |
| Composer: a rule of your own that runs `composer install` from `composer.lock` | Supported | Not supported | Not supported | Supported with a hosted patch |
| Maven: rules_jvm_external `maven.install` with a `lock_file` | Supported with Bazel 7.4.0 or later | Supported with Bazel 7.4.0 or later | Not supported | Supported |

These words are the table's own, not the [v5 support tiers](#v5-support-tiers). In
particular "Not supported" does not mean that the command refuses: in several cells it runs,
exits 0 and leaves a build that fails (the known problems below). What a cell says:

- **Supported**, for hosted and vendored mode: after the one command of the mode
  (`scan --mode hosted` or `scan --mode vendored`; for Maven
  `get <purl> --mode hosted` or `get <purl> --mode vendored` at the Bazel root), the next
  `bazel build` takes the patched package with no other step, and the undo (`rollback`,
  `vendor --revert`) brings the upstream build back. The one exception is a build that may
  not update Bazel's own lock (see below). A test builds exactly that on a real Bazel, for
  the shape the list below names.
- **Not supported**: socket-patch promises nothing about what a Bazel build holds after the
  mode ran, so do not use it for a package that Bazel builds. In most of these cells the
  patch does not reach the build, or the build breaks (see the known problems below).
  Vendored mode for PyPI and Composer declines instead: the command exits 1 and
  writes nothing. For PyPI that is where the call of the row reads a file the
  run would rewrite
  ([Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode)),
  for Composer in every Bazel workspace ([Bazel workspaces: Composer](#bazel-workspaces-composer)).
  For PyPI it declines outside the condition of its cell, which
  [Bazel workspaces: PyPI vendored mode as a download cache](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache)
  spells out.
  Vendored mode for RubyGems declines the same way wherever the condition of its cell, or
  another one of
  [Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode), does
  not hold.
- **Supported**, for VEX: `socket-patch vex` and `--vex` say `not_affected` of a package the
  Bazel build takes patched, and `affected` of one whose patch Bazel does not build.
  [Bazel workspaces: VEX](#bazel-workspaces-vex) has the cases and the limits; a gem vendored
  with `--allow-vendored-in-bazel` is one of the limits. The NuGet cell names another: of a
  hosted patch `vex` writes no document on a machine whose NuGet folder still holds the
  unpatched package (the last list below). For Maven,
  [Bazel workspaces: Maven](#bazel-workspaces-maven) says what `vex` checks of the hub before
  it attests an entry, and that it says `affected` of a patch that only a Maven or Gradle
  build holds while a pinned hub fetches the jar.
- **Supported with a condition**, for VEX: under the condition the cell names, the document
  says `not_affected` of a package the Bazel build takes patched, and a test holds it to
  that. It does not say `affected` of a
  package whose patch is in no build of Bazel's, one that is only in an installed copy, say:
  of that package it still says `not_affected`. Do not publish that document.

**Agent mode is not supported for Bazel builds, in any ecosystem.** Agent mode is made for
the copies a package manager installed: `socket-patch apply` patches them after each install.
A Bazel build takes its packages from what its rulesets read and runs no such step. Whether
an agent-mode patch reaches a Bazel build differs from one ruleset to the next, and no
release promises it for any of them. Use hosted mode for a package that Bazel builds, or
vendored mode where the table lists it. Agent mode stays what it is for whatever uses the
installed copies outside Bazel.

What the table was tested with:

- **Bazel** 9.3.2, 8.8.2 and 7.7.2 on Linux, and 9.3.2 on macOS (not Composer); Maven also
  on 7.4.0. Every row is a workspace under Bzlmod (`MODULE.bazel`): nothing is tested for
  dependencies that a `WORKSPACE` file declares.
- **npm**: aspect_rules_js 3.6.0, `npm.npm_translate_lock(pnpm_lock = "//:pnpm-lock.yaml")`
  without `update_pnpm_lock`, and a lock of `lockfileVersion: '9.0'`. Hosted mode there both
  with the pin it writes beside `trustLockfile: true` and with the lock it routes through a
  named registry, and with that pin beside a `patches` entry of the hub for the package.
  Hosted mode also with `update_pnpm_lock = True`, where rules_js runs a
  pnpm of its own: with the pnpm it picks itself (10.34.9) and no `data`, and with pnpm
  11.28.10 and `pnpm-workspace.yaml` in `data`, pinned and routed, that pnpm stated by
  `pnpm_version`, by `pnpm_version_from` and by a `use_pnpm` label.
  [Bazel workspaces: npm](#bazel-workspaces-npm) says what hosted mode does on such a hub.
- **PyPI**: rules_python 2.5.0-rc4, `pip.parse(requirements_lock = "//:requirements.txt")`,
  and a root `requirements.txt` with hashes. Vendored mode pins the wheel by its URL, as
  hosted mode does, commits it, and makes Bazel take the committed copy with a `--distdir`
  line in [`.bazelrc`](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache); the test
  builds it with the patch host stopped.
- **Go**: gazelle 0.54.0 with rules_go 0.65.0 (Bazel 9 and 8) and gazelle 0.45.0 with
  rules_go 0.53.0 (Bazel 7), `go_deps.from_file(go_mod = "//:go.mod")` with
  `go_deps.config(check_direct_dependencies = "error")`, and the module required directly in
  `go.mod`. Vendored mode keeps its copy out of Bazel's packages with
  [`.bazelignore`](#bazel-workspaces-bazelignore). Hosted mode for Go has the limit of the
  matrix at the top: free-tier patches.
- **RubyGems**: rules_ruby 1.0.0-rc2, `ruby.bundle_fetch` with `gemfile` and `gemfile_lock`,
  with no `gem_checksums` or with one written out in the call that does not name the gem or
  holds it to the sha256 of the patched gem, and a `Gemfile.lock` that has a `CHECKSUMS`
  section. That section is what holds the patched gem to its sha256, in Bundler's step of
  the build: with a lock that has none the build takes whatever the patch registry serves.
  A gem that `gem_checksums` names is left as it is until its entry holds the sha256 of the
  patched gem, and so is every gem beside a `gem_checksums` that is not written out in the
  call: see [Bazel workspaces: RubyGems](#bazel-workspaces-rubygems). Vendored mode:
  that call with no `gem_checksums` and that lock, with the project at the Bazel root and
  the Bazel release in `.bazelversion`; the files it writes were built with Bundler 2.6.9 in
  the lock as well, written by hand;
  [Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode) has
  every condition.
- **Cargo**: rules_rust 0.75.0 (Bazel 9 and 8) and 0.56.0 (Bazel 7), `crate.from_cargo` with
  `cargo_lockfile = "//:Cargo.lock"`, `manifests = ["//:Cargo.toml"]` and
  `cargo_config = "//:.cargo/config.toml"`, and no cargo-bazel lock (`lockfile`).
- **NuGet**: rules_csharp 0.5.0, `nuget.from_lock` with
  `packages_lock_json = "//:packages.lock.json"` and `nuget_config = "//:nuget.config"`.
  `scan` finds a NuGet package only where a restore unpacked it (NuGet's global packages
  folder, a folder that an `obj/project.assets.json` records, or a `packages` folder): on a
  machine where only Bazel ever ran it finds none, exits 0 and writes nothing. Vendored mode
  was tested for that one tag, with the project at the root of the workspace, a
  `.bazelversion` that names one of the three releases, and the `MODULE.bazel.lock` of a
  build. It keeps a block in `MODULE.bazel` there, and where the checkout does not show that
  the block works it declines the package and writes nothing:
  [Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub) has the block, every
  reason to decline and the limits.
- **Composer**: no ruleset builds PHP, so the two shapes are rules a project writes itself: a
  repository rule that runs `composer install` from the committed `composer.lock` and takes
  the lock with `rctx.read`, and a genrule that runs it in a build action. Composer 2 and PHP
  are the machine's own. Run the command in the project's directory. A project that commits
  its `vendor/` tree for Bazel to read is not one of the two.
- **Maven**: rules_jvm_external 7.2 (Bazel 9), 6.9 (Bazel 8) and 6.5 (Bazel 7), a hub with a
  `lock_file`. [Bazel workspaces: Maven](#bazel-workspaces-maven) says what the command
  writes and when it declines; a hosted `scan` at the Bazel root finds a hub's artifacts, a
  vendored one does not. Vendored mode keeps the committed jar out of Bazel's packages with
  [`.bazelignore`](#bazel-workspaces-bazelignore). Bazel checks no digest of that jar when
  it builds: `socket-patch vendor --check` does, so run it in CI.

A ruleset, a release of one or a way of calling it that the list does not name is not tested.
Treat it as not supported until a build after the command has shown you the patched package.

Bazel's own lock: a command or an undo leaves `MODULE.bazel.lock` stale for PyPI on Bazel 8.5
and later (hosted and vendored mode), for NuGet, and for Cargo under rules_rust 0.75.0. A build that may not update the
lock (`--lockfile_mode=error`) fails until one that may, or
`bazel mod deps --lockfile_mode=update`, has rewritten it. Commit the rewritten lock with the
patch. The same holds for the file of hashes that rules_js keeps under `.aspect/` for a hub
with `update_pnpm_lock`: a build that may not update it (`ASPECT_RULES_JS_FROZEN_PNPM_LOCK`)
fails until one that may has rewritten it.

Known problems. In each of these a command exits 0 today and the next Bazel build fails:

- **Vendored mode for Composer, where its refusal is lifted or does not apply.** In a Bazel
  workspace vendored mode declines a Composer package:
  [Bazel workspaces: Composer](#bazel-workspaces-composer) has the refusal, what lifts it and
  the cases it does not see. In those cases the command exits 0, and a Composer that a Bazel
  rule runs in another directory fails the build with `Source path ... is not found`. Run
  `socket-patch vendor --revert`, then `socket-patch scan --mode hosted`. A test of this
  repository builds that failure on the three Bazel releases.
- **Vendored mode for NuGet, where its refusal is lifted or does not see the cause.** For a
  package of a rules_csharp hub, vendored mode keeps a block in `MODULE.bazel` or declines:
  [Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub) has both. With
  `--allow-vendored-in-bazel`, and for a package that an earlier release vendored, the folder
  stands in `nuget.config` alone, rules_csharp reads it as a URL, and the build fails
  (`Bad URL`, or a crash of Bazel 9.3.2; measured on the three Bazel releases). Run
  `socket-patch vendor --revert`, then `socket-patch scan --mode vendored` without the
  switch, or `--mode hosted`. With the block, the build fails in two shapes that the checkout
  does not show: a workspace that depends on this one as a module, and a module this one
  depends on that has a `nuget.from_lock` with sources of its own. It also fails after the
  `vendor --revert` of an earlier release, which leaves the block and the package beside the
  restored lock: undo with the release that vendored.
- **A hosted Cargo pin that is already in the files, on a hub without `cargo_config`**, which
  is the hub as the rules_rust README shows it: the hub's cargo does not see the patch
  registry that `.cargo/config.toml` defines
  (`registry index was not found in any configuration`). Hosted mode writes no such pin any
  more (see the next list), and it leaves one that is there as it is and reports it applied.
  Add `cargo_config = "//:.cargo/config.toml"` to the `crate.from_cargo` call and commit that
  file, or run `socket-patch rollback`.
- **Cargo on a hub with a cargo-bazel lock** (`lockfile`), in hosted and vendored mode: the
  build stops at ``The current `lockfile` is out of date`` until the repin that message names
  (`CARGO_BAZEL_REPIN=true bazel build ...`). After it the build is the patched one; in
  hosted mode the hub needs `cargo_config` as well.
- **A hosted NuGet pin that is already in the files, under a tag without `nuget_config`**:
  Bazel asks nuget.org alone and the package fails the lock
  (`does not match its contentHash in packages.lock.json`). Hosted mode writes no such pin
  any more (see the next list), and it leaves one that is there as it is and warns
  (`redirect_bazel_nuget_config_undeclared`). Give the tag
  `nuget_config = "//:nuget.config"` and commit that file, which is the shape the table
  lists; or run `socket-patch rollback`, which restores the lock and leaves the
  `nuget.config` it created behind.
- **`rollback` of a hosted gem whose `gem_checksums` entry you changed** to the sha256 of
  the patched gem, as the scan's warning says to: the undo restores `Gemfile` and
  `Gemfile.lock` and leaves the call, which then holds the upstream gem to the wrong sha256
  (`Bundler found mismatched checksums`, or `Checksum was ... but wanted ...` on a machine
  with an empty repository cache). Put the old sha256 back in the entry. See
  [Bazel workspaces: RubyGems](#bazel-workspaces-rubygems).
- **A hosted gem that a call socket-patch does not read holds in `gem_checksums`** (a part
  of `MODULE.bazel` it cannot read, and the cases under *Not seen* and *Not covered* of
  [Bazel workspaces: RubyGems](#bazel-workspaces-rubygems)): the scan pins the gem as it
  does without Bazel, and the build fails in the same two ways, or, with a lock that has no
  `CHECKSUMS` section, keeps the upstream gem. Change the entry by hand to the sha256 of
  the patched gem (the scan wrote it for the gem in the lock's `CHECKSUMS` section, where
  the lock has one), or run `socket-patch rollback`.
- **A vendored gem that `gem_checksums` pins, after an undo.** Vendored mode declines such a
  gem until the entry holds the sha256 of the patched gem, which you write. No undo puts the
  old value back: after `vendor --revert`, `rollback` or `remove` the lock names the upstream
  gem again and the build fails on the entry (`Checksum was ... but wanted ...`) until it
  holds the upstream sha256 again or is deleted. The undo says so in a warning
  (`vendor_gem_bazel_checksum_left`).
- **Vendored npm on a hub with `update_pnpm_lock = True`** (measured with pnpm 9 and 10):
  the pnpm that Bazel runs does not see `.socket/vendor`. Use hosted mode there.
- **`rollback` of a hosted npm pin on such a hub that an earlier release wrote, where the
  `pnpm-workspace.yaml` the hub lists holds only what hosted mode writes**: the undo removes
  the file, and the call then names a missing one. Put the file back with a comment line in
  it. Hosted mode pins nothing beside such a file now.
- **Vendored Go with gazelle 0.36.0 or older**: `go_deps` rejects the directory `replace`
  (`local file path not supported in replace directive`). Use hosted mode, or a gazelle of
  the list above.

In these a command exits 0 and the Bazel build passes on the unpatched package:

- **Hosted Cargo on a hub without `cargo_config`.** The hub's cargo would not see the patch
  registry, so hosted mode writes nothing for the crate and warns
  (`redirect_cargo_bazel_config_unread`). Commit `.cargo/config.toml`, add
  `cargo_config = "//:.cargo/config.toml"` to the `crate.from_cargo` call and run the command
  again, or use vendored mode: see [Bazel workspaces: Cargo](#bazel-workspaces-cargo).
- **Hosted NuGet on a tag without `nuget_config`.** Bazel would ask nuget.org alone, so
  hosted mode writes nothing for the package and warns
  (`redirect_bazel_nuget_config_undeclared`). Give the tag
  `nuget_config = "//:nuget.config"` and run the command again: see
  [Bazel workspaces: NuGet](#bazel-workspaces-nuget).
- **Hosted NuGet on a machine without a restore.** `scan` reads no package out of
  `packages.lock.json`, so where only Bazel ever ran it finds none and writes nothing. Run it
  where `dotnet restore` has run.
- **Vendored NuGet in a build that may not fetch.** `--nofetch` in an output base that built
  the unpatched project, and `--vendor_dir` with `--nofetch` over a vendor directory made
  before the patch, build the package Bazel already has, with a warning of Bazel's. Fetch
  again, or run `bazel vendor` again. Vendored mode declines where it sees a vendor directory
  at the root of the workspace or `--vendor_dir` in an rc file; it does not see `--nofetch`,
  in an rc file or on a command line.
- **Go, when another Bazel module of the build requires a higher version** of the patched
  module: gazelle builds that version and drops the replacement. With
  `go_deps.config(check_direct_dependencies = "error")` and the module required directly in
  `go.mod`, as in the list above, gazelle fails the build instead.
- **Hosted PyPI, when `pip.parse` takes the requirements of the build's platform from
  another file** than the one socket-patch rewrote (`requirements_by_platform`,
  `requirements_linux` and its siblings).
- **Hosted npm on Bazel 7, where the hub has a `patches` entry for the package** and Bazel
  has built the package before. For such a package rules_js unpacks the tarball when it
  fetches it and hands the build a directory (3.6.0, read in its source; without the entry
  it hands over the tarball), and Bazel 7 does not look into a source directory. So after
  the scan Bazel 7 fetches the patched tarball and keeps the output it built from the
  upstream one, and after `rollback` it keeps the patched output the same way. Run
  `bazel clean` after the scan and after `rollback`. A machine that has not built the
  package builds the patched one, and so do Bazel 8 and 9. `vex` reads the lock and says
  `not_affected` in the meantime. A test builds this on Bazel 7.7.2. rules_js unpacks a
  package with lifecycle hooks the same way, which was not measured.
- **RubyGems, where Bazel does not fetch the hub again**: a hub pinned in a vendor directory
  (`VENDOR.bazel`) that was made before the patch, and a build with `--nofetch` after an
  earlier fetch, keep the gems they have, in every mode. Measured by hand on Bazel 9.3.2;
  no test here runs it, and `vex` does not see it.

[Bazel workspaces: VEX](#bazel-workspaces-vex) lists what the document says in such cases.

And six that concern neither:

- **Vendored PyPI is a download cache, not a lock that names the copy.** The line of
  `requirements.txt` is the hosted one, so pip outside Bazel asks the patch host for the
  wheel; Bazel replaces a changed or missing copy from the patch host, without a message,
  when it can reach it (it never builds other bytes than the pinned wheel's); and a
  downloader config that blocks the patch host fails the build although the copy is
  committed, which is why vendored mode declines where an rc file of the checkout names
  one or imports a file from outside the checkout. `socket-patch vendor --check` is what
  holds the committed wheel to the patch: run it in CI.
- **Vendored Cargo under rules_rust 0.75.0, with the `.bazelignore` line of the copies
  commented out**: a build writes a `BUILD.bazel` into the committed copy, and right after it
  `vendor --check` exits 1 (`vendor_inventory_mismatch`) and `vex` leaves the patch out,
  although the build is the patched one. A second `scan --mode vendored` puts the copy right.
  Under the line, which the scan writes, that file is no change of the copy: the check passes
  and `vex` attests the crate. See
  [Bazel workspaces: the build file in a vendored crate](#bazel-workspaces-the-build-file-in-a-vendored-crate)
  for the other cases without the line.
- **`vex` for a hosted NuGet patch**, on a machine whose NuGet folder still holds the
  unpatched package, as the one that ran the scan does: it writes no document and exits 1
  (`not_applied`), although the Bazel build is the patched one. Where that folder holds
  nothing, as on a runner that only ran Bazel, it attests the package.
- **Hosted NuGet prints the access token of the patch in the build's output.** rules_csharp
  asks the Socket source for every package of the lock, and Bazel prints a warning with that
  source's URL, the token in it, for each package the source does not hold.
- **Vendored RubyGems and Bundler outside Bazel.** The lock names the committed gem by a
  relative `file:` URL, which Bundler by itself does not install from: `bundle install` on a
  machine that has not installed the gem fails, and so does every `bundle lock --update`,
  until `vendor --revert`. On a machine that installed the gem before the patch, Bundler
  keeps that installed copy: `bundle install` passes there and the program runs the
  unpatched gem, with no error. The run says both in a warning. Hosted mode serves both
  builds.
- **Vendored RubyGems in an output base that fetched the gems before.** Bazel does not watch
  the committed gem. When the gem alone changes afterwards (another commit with the same
  `Gemfile.lock`, a damaged file), such an output base keeps building what it fetched, never
  the changed bytes, until it fetches the hub again: after a change of `Gemfile.lock`, or
  after `bazel clean --expunge`. The same holds the other way: an output base that fetched a
  damaged gem keeps failing after `repair` put the gem right, until it fetches the hub
  again.

### Bazel workspaces: a project that Bazel does not build

Whether Bazel builds a project is not in the checkout's files. socket-patch takes every project
for one of a Bazel workspace when its directory, or one above it up to the root of its git
checkout, holds a Bazel workspace file
([the lookup](#bazel-workspaces-bazelignore)): a PHP or Maven service of a monorepo whose other
parts Bazel builds, and a checkout that kept a `WORKSPACE` file from a trial, are such
projects too. What the sections below then do for it:

- Composer: vendored mode is declined until the lock names a vendored copy
  ([Bazel workspaces: Composer](#bazel-workspaces-composer)).
- RubyGems: where a `ruby.bundle_fetch` call reads the project's `Gemfile` and lock and the
  checkout shows that it builds, vendored mode commits the gem as its archive, for the hub
  ([Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode)).
- PyPI and RubyGems: vendored mode is declined where a hub call of the workspace reads the
  project's lock, or may read it
  ([Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode)).
  For a PyPI package it writes the wheel as a download cache of Bazel instead, with a line
  in the `.bazelrc` at the Bazel root, where the checkout shows that this works
  ([Bazel workspaces: PyPI vendored mode as a download cache](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache)).
- NuGet: for a package whose lock a rules_csharp `nuget.from_lock` reads, vendored mode
  keeps a block in the root `MODULE.bazel`, or declines the package where it cannot show
  that the block works. It also declines a package whose lock such a tag may read, behind a
  part of the workspace files that is not read
  ([Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub)).
- Go, Cargo and Maven: the `.bazelignore` at the Bazel root gets two lines for each kind of
  copy under `.socket` that a run wrote: the Go module copies, the vendored crates of a crate
  hub, the jars that vendored mode keeps for a rules_jvm_external hub
  ([Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)).
- npm: hosted mode writes nothing for a root pnpm lock whose rules_js hub may hide
  `pnpm-workspace.yaml` from its pnpm, and routes a pnpm lock that a hub reads, or may read,
  through a named registry only where the hub's build takes a routed lock
  ([Bazel workspaces: npm](#bazel-workspaces-npm)).
- Hosted mode leaves a crate, a NuGet package or a gem unpinned, with a warning, when a hub
  call of the workspace may read the project's lock and is not written out plainly.
- Maven: hosted and vendored mode patch a pinned rules_jvm_external hub that builds the
  artifact, with an entry in the root `MODULE.bazel` (vendored mode also commits the jar
  under `.socket/vendor/maven/`), and a run that does not patch such a hub says so, per
  patch, when the hub builds the artifact, or may
  ([Bazel workspaces: Maven](#bazel-workspaces-maven)).
- VEX: a package is attested `affected` when a hub call names the project's lock, and a
  Maven artifact when a pinned rules_jvm_external hub fetches its jar, whichever project of
  the workspace holds the patch ([Bazel workspaces: VEX](#bazel-workspaces-vex)).

`SOCKET_NO_BAZEL=1` in the environment switches all of it off (`1`, `true`, `yes`, `on`, `y`
or `t`, in any case, as for the other switches that are read from the environment alone; an
empty or any other value does not). Every command then does what it does for a project in no
Bazel workspace: the same files, the same output, the same exit code, and no word about the
variable. The in-memory engine asks its host for no Bazel file. A program that socket-patch
starts inherits the variable, so a socket-patch which that program starts (a hook of a
package manager) does the same. There is no flag for it: `vex --no-bazel` is the VEX
step's own option and switches nothing else off. Set it only for a project that Bazel does
not build. For one that Bazel builds, what it switches off is what keeps a command that exits
0 from leaving a build that fails, or one that is not patched.

The variable is for the whole run, and whether Bazel builds a project is a fact of each
project. A bare `scan` covers every project of a checkout, so with the variable set a project
that Bazel does build is treated the same: it loses every guard above, and the run still
exits 0. Set it for runs in the directory of the project that Bazel does not build, not for a
run over a checkout that also holds projects Bazel builds. There is no setting per project.

A Maven patch shows what that means. With the variable set, `vendor` beside a Maven or Gradle
build vendors for that build alone, as in a checkout without the workspace file: it edits the
poms, writes the tree under `.socket/vendor/`, exits 0, writes nothing for a hub and says
nothing of one. A Bazel build that is there after all then keeps the upstream jar of a patch
the run reported as vendored. In a checkout that only Bazel builds, `vendor` refuses the patch
for want of a build (`vendor_jvm_shape_unsupported`), as in any tree without a `pom.xml` or a
Gradle build, and a hosted run leaves it unpinned.

What an earlier run wrote for Bazel is still listed and undone with the variable set:

- The block that hosted and vendored mode keep in the root `MODULE.bazel`
  ([Bazel workspaces: Maven](#bazel-workspaces-maven)): `list`, `vex`, a scan, `vendor --check`
  and `repair` read its entries as they do without the variable, an entry of hosted mode as a
  hosted pin and one of vendored mode as the wiring of the jar committed under
  `.socket/vendor/maven/<patch id>/`. An entry that no pinned hub takes any more still
  attests nothing in `vex`, and `vendor --check` still names a vendored one. `rollback`
  and `remove` take a hosted entry out; they and `vendor --revert` take a vendored entry out
  with its directory and its ledger entry, and the checkout is as it was before the patch.
  `repair` puts back a lost directory of a patch that only a hub takes. No entry is written or
  replaced: `vendor` leaves a hosted entry where it is, a hosted run leaves a patch that
  vendored mode keeps for a hub alone vendored, and a hosted scan takes no stale entry out.
  Beside a Maven or Gradle build the hub's directory is a copy that only a `vendor` run
  without the variable writes: one that was lost stays lost, `vendor --check` names it, and
  the undo still takes its entry out.
- The block that vendored mode keeps there for the NuGet packages of a rules_csharp hub
  ([Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub)): `vendor --revert`,
  `rollback` and `remove` take the folder of a patch out of it, and the block with its last
  folder, as they do without the variable. No folder is added: a vendored run writes a
  package as in a checkout without the workspace file.
- A gem committed for a rules_ruby hub
  ([Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode)):
  `list` shows it as vendored and `vendor --check` holds it to the patch. `vendor --revert`,
  `rollback` and `remove` put the `Gemfile` and its lock back and remove the committed gem,
  and warn as they do without the variable where the `gem_checksums` of a call still hold
  the gem to the patched one. No gem is committed this way.
- The `.bazelignore` lines: no pair is added, and the pair of a copy that is gone is removed
  by the command that removed the copy (`rollback`, `remove`, `vendor --revert`, `repair`, a
  scan).
- A PyPI wheel committed as a download cache
  ([Bazel workspaces: PyPI vendored mode as a download cache](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache)):
  `list` shows it as vendored and `vendor --check` holds it to the patch. `vendor --revert`,
  `rollback` and `remove` put the pin of `requirements.txt` back, remove the wheel and take
  its line out of the `.bazelrc` at the Bazel root. No line is added.

## Bazel workspaces: npm

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

aspect_rules_js reads the pnpm lock itself, so a hosted pin in `pnpm-lock.yaml` is what the
build links, and no pnpm runs. One wiring differs. With `update_pnpm_lock = True` on
`npm.npm_translate_lock`, rules_js runs a pnpm of its own during the build whenever the lock
or a `package.json` is not what the hashes it keeps under `.aspect/` say:
`pnpm install --lockfile-only`, in a directory that holds the lock, the `package.json` files
and what the call lists as `data`, and nothing else of the checkout.

pnpm 11 and later reject a lock that names the patch server unless `pnpm-workspace.yaml`
holds `trustLockfile: true`, which hosted mode writes. A hub that does not list that file
hides the setting from its pnpm, and the build fails (`ERR_PNPM_TARBALL_URL_MISMATCH`). For
such a hub hosted mode therefore writes nothing for the project's root pnpm lock:
`scan --mode hosted` and `get --mode hosted` exit 0, report each npm package of that lock as
skipped (`redirect_unconfirmed`) and warn `redirect_pnpm_bazel_workspace_hidden`. A project
that also has a lock of npm's gets no pin there either: a package that the unpinned pnpm
lock still names is skipped as `redirect_unattributable`. The members' own locks of a
workspace that keeps one lock per member (`sharedWorkspaceLockfile: false`) are pinned as
without Bazel: the hub reads the root lock alone. The build stays the unpatched one that
passes. The warning names the call by its file and line, as the file writes it, and the line
to add to it; for a project below the Bazel root it says that its paths are from that root:

```starlark
npm.npm_translate_lock(
    name = "npm",
    data = ["//:pnpm-workspace.yaml"],
    pnpm_lock = "//:pnpm-lock.yaml",
    update_pnpm_lock = True,
)
```

Run the command again after that: it pins the lock, and the next build takes the patched
package. rules_js asks for this `data` itself (`docs/pnpm.md`, "update_pnpm_lock").

**Named registries for a lock that a hub reads.** For pnpm 11.20 and later hosted mode
can route a patched release through a named registry of `pnpm-workspace.yaml` in place of
`trustLockfile` (see pnpm above). For a lock that a rules_js hub reads it does so in two
shapes of the hub, in which a build took the routed lock on Bazel 9.3.2, 8.8.2 and 7.7.2
with rules_js 3.6.0: the build holds the patched package, a second build changes no file,
and `rollback` brings the upstream build and the files of before back. The project has to
be at the root of the Bazel workspace and have one pnpm lock, the root one, and every call
that reads it has to name it in a plain string, pass nothing but the attributes of the
calls that were built (`name`, `pnpm_lock`, `data`, `update_pnpm_lock`, `use_pnpm`), and
be one of the two:

- **A hub that runs no pnpm**: the call has no `update_pnpm_lock`, or `False`. The lock
  reader of rules_js builds a routed lock as it builds a pinned one, and a build that may
  update nothing passes right after the scan.
- **A hub whose pnpm reads the registries**: `update_pnpm_lock = True`, a `data` that
  lists the `pnpm-workspace.yaml` beside the lock, and a pnpm that the root module states
  as a release of 11.20.0 or later, in one of the ways the list below reads (`pnpm_version`,
  `pnpm_version_from`, a `use_pnpm` that is followed to a tag). That pnpm asks the patch's
  registry about the package and writes the lock back as it is. The first build after the
  scan rewrites the hashes under `.aspect/`, as after any change of the lock. Measured
  with pnpm 11.20.0, 11.28.10 and 12.17.0; a test builds 11.28.10 stated in each of the
  three ways.

Under such a hub the scan routes the lock exactly as it does for the same project without
Bazel, its files and its messages, and `rollback` undoes it the same way. One file is the
exception: where the `pnpm-workspace.yaml` that a hub of the second shape lists says
`trustLockfile: false`, or is YAML that a line cannot be added to, hosted mode writes
nothing, as before (see the cases below), although a routed lock needs no setting. Take
the `trustLockfile: false` out, or set it to `true`, and scan again. Every other hub
keeps the project on the pin with `trustLockfile: true`, exactly as on a patch service
that offers no registry, and the `redirect_pnpm_trust_lockfile` warning names the call and
what kept it off the route ("…
because a Bazel hub reads the pnpm lock (MODULE.bazel:7), and the pnpm it runs for
`update_pnpm_lock` is not stated as 11.20 or later (pnpm 11.19.0): a lock that a hub reads
is routed only where the call of the hub passes nothing but `name`, `pnpm_lock`, `data`,
`update_pnpm_lock` and `use_pnpm`, and either leaves `update_pnpm_lock` off, or lists
pnpm-workspace.yaml in its `data` and states a pnpm of 11.20 or later …"). What keeps a
hub off the route:

- A `pnpm_lock` that is not written out in a plain string, or that names a workspace
  member's own lock, and a project below the root of the Bazel workspace: no build of
  these was run.
- A project that keeps a lock per workspace member (`sharedWorkspaceLockfile: false`),
  whichever of its locks the hub names ("… and the project has workspace members with pnpm
  locks of their own, a layout that no routed lock was built with …"). The route records
  its overrides in every lock of the project, and the pnpm of a hub resolves in a directory
  that holds the one lock its call names: no build of that was run either.
- Any other attribute on the call than the five above, and a `*` or `**`, which may pass
  one ("… and its `patches` is an attribute that no routed lock was built with …"). A
  routed lock holds the patched release under another version (`socket-<id>:1.0.0`), so a
  `patches` entry that is keyed by the package's name and version names no package of it,
  and rules_js fails the build on such an entry (``Patch file key … does not match any
  npm packages``, measured on the three Bazel releases); the pin keeps the package's key
  and builds, which a test holds (for Bazel 7 see the known problems of
  [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported)). With
  `npm_package_lock`, `yarn_lock` or `preupdate` a pnpm writes the lock anew, and the
  other attributes that are keyed by a name and a version (`bins`, `lifecycle_hooks`,
  `package_visibility`, `public_hoist_packages`, `replace_packages`,
  `custom_postinstalls`) would stop naming the package: none of these was built with a
  routed lock. Nor was any other attribute, `npmrc` and `verify_node_modules_ignored`
  among them, so a hub with one keeps the pin until a build is run for it.
- An `update_pnpm_lock` that is not written out as `True` or `False`.
- A `data` that is not a list of strings that holds the label of the file. The pnpm of
  such a hub fails the build on a routed lock (`ERR_PNPM_MISSING_NAMED_REGISTRY`, measured
  on the three Bazel releases with pnpm 11.28.10).
- A pnpm that is not stated as 11.20 or later: the one rules_js picks, one stated in a way
  that is no version, and an older one. With the file listed such a pnpm builds the routed
  lock only until it resolves again. Once a `package.json` asks for another package, pnpm
  11.19.0 puts the upstream release back in the lock without a word, and pnpm 10.34.9
  fails the build (`ERR_PNPM_SPEC_NOT_SUPPORTED_BY_ANY_RESOLVER`); pnpm 11.20.0, 11.28.10
  and 12.17.0 keep the patched release (measured on Bazel 9.3.2). A prerelease
  (`11.20.0-rc.1`) and a number of fewer than three parts (`11.20`) do not count as stated
  either.
- A pnpm that is not shown to be the one the root module states. The route takes a stated
  release for the pnpm of the hub only where its repository is one of the use of the pnpm
  extension that every module shares: the hub has no `use_pnpm`, or a `use_repo` on the
  name of a proxy of that extension takes the repository by its name. A `use_repo` on
  another extension's proxy can take a repository under the name of a `pnpm.pnpm` tag, a
  use of the extension with `isolate = True`, or with an `isolate` that is not written
  out, has tags and repositories of its own, and an `inject_repo` on the extension is not
  read. Nor does a release count that a use of the extension with `dev_dependency` states
  ("… a use of the pnpm extension with `dev_dependency` states a release for it, and Bazel
  drops such a use under `--ignore_dev_dependency` …"): a build under that option has no
  such tag (read in Bazel's source at 7.7.2, 8.8.2 and 9.3.2; not built), so its hub runs
  the pnpm that rules_js picks, a pnpm 10 at 3.6.0, which builds a routed lock only until
  it resolves again. The pin is not held to any of this: for it such a release counts as
  it did, and it builds with either pnpm, because its setting is in the file the hub
  lists.
- A call that Bazel may not run as it is written: the hub's own, the `use_repo` that takes
  its pnpm, or a `pnpm.pnpm` tag that states the release, where the call is no statement of
  its own (behind a condition, in a comprehension), and such a tag whose `name` is not
  written out in a plain string, which may make another repository ("… a tag that states a
  release for it is not a statement of its own, so it may not run as it is written …").
  The hub can then run the pnpm that rules_js picks. The pin reads each of these calls as
  it is written, as before.

The route is taken only where it is certain which hubs read the lock, so what the reader
could not see counts as a hub that may read it in another shape, also beside a call in one
of the two: a file that `MODULE.bazel` includes and that is missing or unreadable, a use
of the extension that is not a plain call of a tag, and a `WORKSPACE` file that cannot be
read or that brings in rules_js (a `load` from `@aspect_rules_js`, a `load` of
`npm_translate_lock`, or a call of that rule), whose repositories are not looked through.
A `WORKSPACE` file that is about something else blocks nothing. Unlike the answer above,
which passes over what it cannot see so that no project loses a patch, declining the route
costs nothing: the project gets the same pin as before, and the warning names what was not
read ("… because a Bazel hub may read the pnpm lock (WORKSPACE:3: it brings in rules_js,
…), in a shape that was not read …"). For a project below the Bazel root the warning says,
as the one above does, that its paths are from that root. A project that was routed and
whose hub is no longer in one of the two shapes leaves the route on its next scan, the
lock and the workspace file together. One that was pinned and whose hub now is in one
moves to the route, and a `trustLockfile: true` that the earlier run wrote goes as it does
without Bazel.

Where hosted mode writes nothing for the root lock (the hub above), a route of an earlier
run is left exactly as it is, in the workspace file and in every lock, and a
`pnpm-workspace.yaml` that holds nothing but such a route counts as a file that holds only
what hosted mode writes. That holds for every hosted scan, whatever it was granted: one
with a patch for a package of the lock, one with none and one that crawled nothing all
leave the files and give the same warning. `repair`, `scan --prune` with no mode,
`rollback` and `remove` settle a route from the lockfiles alone and work as without Bazel.
They read no Bazel file, for this route as for any other hosted pin: under a hub whose
`data` lists a `pnpm-workspace.yaml` that a routed scan created, they still delete that
file with the last of the route, and the build is then handed a missing file. Put a
comment line in the file first, as the warning of a hosted scan says; a hosted scan itself
never deletes the file under a hub that reads, or may read, the lock.

The file the hub lists has to be one that a pin and its undo leave standing, so hosted mode
also writes nothing for a hub that lists it in three cases, and the warning then names what
the file needs and no label:

- **The file would hold only what hosted mode writes**: there is none, or it is empty, or
  holds only `packages:` and `- '.'`, or is the file an earlier hosted run created. Hosted
  mode would create or fill it, but `rollback` removes a file that holds nothing else (it
  cannot tell it from one hosted mode created), and the call would then name a file that is
  not there, which fails the build. Put a comment line in the file, creating it where there
  is none. The same step comes first, before the label, where the hub does not list the
  file yet.
- **Hosted mode does not write the setting to the file**: it says `trustLockfile: false`
  (or any value but `true`), which hosted mode leaves as it is, or it is YAML that a line
  cannot be added to (a flow-style root, several documents). The pnpm of the hub would read
  the file and still reject the lock. Set `trustLockfile: true` in it yourself, or take a
  `trustLockfile: false` out: hosted mode then writes the setting with a pin, and none
  where it routes the lock. This case comes before the route, so it holds also where the
  lock would be routed.
- **Hosted mode is told not to write to the file** (`--no-trust-lockfile-config`), and the
  file does not hold `trustLockfile: true` already. The option keeps the setting out of
  the file, and the registries of the route with it, so the pin would be one that the pnpm
  of the hub rejects (`ERR_PNPM_TARBALL_URL_MISMATCH`, measured on the three Bazel
  releases with pnpm 11.28.10). Drop the option, or set `trustLockfile: true` in the file
  yourself. A project that an earlier run routed is not this case as long as the file
  holds the route of every pin: the run then has nothing to write there and needs no
  setting, and it reports the packages as applied, as it does without Bazel (a test builds
  it). Where it would have to add to the route, it writes nothing and warns as above. A
  scan under the option that crawls nothing is not this case either: it adds no pin, so it
  takes out what a route left and no lock uses, in the lock and in the file together, as
  it does without Bazel, and says nothing of the hub. A hub that runs no pnpm, or one that
  is known to be older than 11, is pinned under the option as it is without Bazel: no pnpm
  of the build asks for the setting.

Hosted mode withholds when one call names the project's `pnpm-lock.yaml` in a plain string
and all three hold for it:

- `update_pnpm_lock` is `True`, or is not written out as `True` or `False`.
- `data` is not a list of strings that holds the label of the `pnpm-workspace.yaml` beside
  the lock, or it is and the file is one of the three cases above.
- The pnpm it runs is stated as 11 or later, or in a way that is no version (`latest`, a
  constant, a `package.json` that cannot be read). That pnpm is the repository `use_pnpm`
  names, `@pnpm` without one, and a `pnpm.pnpm` tag of that `name` states its release: in
  `pnpm_version`, or in the `packageManager` of the `package.json` that `pnpm_version_from`
  names; of several tags the newest release counts. Where the workspace states none,
  rules_js runs one it picks: its newest pnpm 8 through 2.9.3, its newest pnpm 10 from
  3.0.0 through 3.6.0 and at 4.0.0-alpha.0 and 4.0.0-alpha.1 (read in its source). Those
  take a pinned lock, so nothing is withheld for a release of aspect_rules_js of 1, 2 or 3
  and for those two: the release the root module asks for with `bazel_dep`, or pins with a
  `single_version_override`, and the one `MODULE.bazel.lock` selected, where that file is
  there. For any later release, for a version that is not written out and for a ruleset
  that an override takes from elsewhere than a registry, the choice is not known and
  counts as a pnpm that may be 11 or later; a `pnpm.pnpm` tag that states the release
  settles it.
  A `use_pnpm` is followed to such a tag only where a `use_repo` takes its repository by
  position, under the tag's own name. One that names a repository `use_repo` renames
  (`use_repo(pnpm, eleven = "pnpm")`, which runs the pnpm of the tag `pnpm`), or a
  repository of another extension or rule under a name that no tag has, is read as no
  version.

What is not written out counts against writing, because a failing build is worse than a
patch that a warning explains. So a hub whose `data` is a constant gets no new hosted pin
until the list is written out in the call, also where the constant lists the file and the
build would take the pin (measured); the warning then says to write `data` out as a list
that holds the label. A hub whose `update_pnpm_lock` is a constant is taken as one that
keeps the lock up to date, whatever the constant holds. A lock that is pinned already stays
pinned. Everything else is as it is without Bazel: a hub without `update_pnpm_lock`, one
that runs pnpm 10, one that lists a file of your own that takes the setting, a project whose
lock no call names, and a project in no Bazel workspace.

Not read, so that the lock is pinned as it is without Bazel: a `WORKSPACE` file; a hub in a
workspace file that cannot be read; a pnpm release that another Bazel module of the build
asks for; and a repository named `pnpm` that another extension makes and a `use_pnpm`
names. Where the pnpm of such a build is 11 or later and does not read the setting, the
build fails as above. Not read either is a `trustLockfile` that reaches the pnpm of the
build another way (`pnpm_config_trust_lockfile` in Bazel's environment): hosted mode
withholds there as well. Not read either: a hub that names the lock of a workspace member
(`pnpm_lock = "//packages/a:pnpm-lock.yaml"`), which is pinned as without Bazel. The
in-memory engine reads the Bazel files beside the lock or beside a `pnpm-workspace.yaml`
(`MODULE.bazel`, the `*.MODULE.bazel` files it can include and the `WORKSPACE` files) and
gives the answer of a checkout with the same files; it sees no Bazel root above the
project, for the pin and for the route through a named registry alike (a project in a
directory of a Bazel workspace is routed in memory where a checkout is not), and no
`MODULE.bazel.lock`, and a `pnpm_version_from` file that is not among the project's own
manifests reads there as a release that is not written out, so a lock that a checkout pins
can be left as it is in memory, and one that a checkout routes can be pinned there.

## Bazel workspaces: Maven

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

A rules_jvm_external hub (`maven.install` in `MODULE.bazel`) builds the jars that its own lock,
`maven_install.json`, names, each at the sha256 the lock holds. It reads no `pom.xml` and no
Gradle file. A lock with `m2local` takes a jar that none of its repositories lists from the
Maven local repository, at the lock's sha256 too. So a patch in a `pom.xml`, a Gradle build or
an installed jar does not reach what Bazel builds.

Hosted mode patches a pinned hub. The hub fetches each jar through a repository of its own,
and Bazel's `override_repo` (7.4.0 and later) puts another repository in its place. A hosted
`socket-patch scan` or `socket-patch get <purl> --mode hosted`, run at the Bazel root, appends
one block to the root `MODULE.bazel`, after one blank line:

```
# >>> socket-patch: Maven patches for Bazel (managed block: socket-patch writes and removes it) >>>
socket_patch_http_file = use_repo_rule("@bazel_tools//tools/build_defs/repo:http.bzl", "http_file")

socket_patch_maven = use_extension("@rules_jvm_external//:extensions.bzl", "maven")

# pkg:maven/<group>/<artifact>@<version>, Socket patch <uuid>
socket_patch_http_file(
    name = "socket_patch_<repository>",
    downloaded_file_path = "v1/<group path>/<artifact>/<version>/<artifact>-<version>.jar",
    sha256 = "<sha256 of the patched jar>",
    urls = ["<the patched jar on the Socket patch host>"],
)

# If Bazel stops at the next line ("does not generate repository"), the hub's lock no longer pins
# <group>:<artifact> at <version>: run `socket-patch rollback pkg:maven/<group>/<artifact>@<version>`.
# Do not change it to inject_repo(): the build would pass without the patch.
override_repo(
    socket_patch_maven,
    <repository> = "socket_patch_<repository>",
)
# <<< socket-patch <<<
```

`<repository>` is the name the ruleset gives the artifact's repository: group, artifact and
version joined by `_`, with `_` for each `.` and `-`. The label of `use_extension` is the one
the checkout's own hub is made with. There is one entry per patch, from its `# pkg:maven/` line
to the `)` of its `override_repo`, and the entries stand in the order of their repository names.

- **What changes.** `MODULE.bazel` alone. The hub, `maven_install.json`, every label, the
  artifact's dependencies and `MODULE.bazel.lock` stay as they are: a build under
  `--lockfile_mode=error` passes, the ruleset's relock (`REPIN=1 bazel run @<hub>//:pin`) leaves
  the lock as it is, and `bazel mod tidy` leaves the block as it is. Commit `MODULE.bazel`. The
  URL holds the token of the patch, as a hosted pin in `pom.xml` does.
- **The build.** Bazel downloads the patched jar from the Socket patch host and checks its
  sha256. A machine that cannot reach the host, or a host that serves other bytes, fails the
  build: it never falls back to the upstream jar.
- **A project that Maven or Gradle builds too.** The same run pins both: `pom.xml` (or the
  Gradle files) and `MODULE.bazel`. The patch counts as `applied` when either build took it,
  and the warning below says when the Bazel build did not.
- **The undo.** `socket-patch rollback` and `socket-patch remove` take the entry out, and with
  the last entry the block and the blank line before it: the file is then byte for byte what it
  was. A new block is written in the line break of the file, the more frequent one when the
  file has both. `socket-patch list` shows the pin with `MODULE.bazel` as its file, and
  `socket-patch vex` attests it while a pinned hub fetches the jar at the entry's version and
  no rc file of the checkout switches the entry off, on whatever line, or cannot be read.
- **A version bump of a patched artifact.** The relock passes. Then every Bazel command that
  evaluates the hub stops at the entry's `override_repo(` with `does not generate repository
  "<repository>", yet it is overridden via override_repo()`, until `socket-patch rollback
  <purl>` has taken the entry out; the comment above that line says so. A dependency bot's bump
  of a patched artifact stays red until then. `socket-patch vex` attests nothing for such an
  entry. Bazel has nothing softer: with `inject_repo`, which its message suggests, the build
  passes on the upstream jar.
- **A block that was changed by hand**, also in its first line alone, is neither written to
  nor trusted: the run gives `maven_bazel_unreadable` with its line, and `rollback`, `remove`
  and `list` refuse (`hosted_wiring_contested`) and name `git checkout -- MODULE.bazel`. A
  block is socket-patch's when it is, byte for byte, what socket-patch writes for the patches
  it names, in one kind of line break.

Vendored mode patches a pinned hub through the same block, with the jar in the checkout.
`socket-patch get <purl> --mode vendored`, `scan --mode vendored` and `vendor`, run at the Bazel
root, download the patched jar once, from Socket's patch service, and write:

```
.socket/vendor/maven/<patch uuid>/REPO.bazel          # makes the directory a Bazel repository
.socket/vendor/maven/<patch uuid>/file/BUILD.bazel    # one public filegroup named `file`
.socket/vendor/maven/<patch uuid>/file/<artifact>-<version>.jar
.socket/vendor/maven/<patch uuid>/.gitignore          # `!*`: a `*.jar` rule must not drop the jar
```

and, in the block, an entry whose repository is that directory:

```starlark
socket_patch_local_repository = use_repo_rule("@bazel_tools//tools/build_defs/repo:local.bzl", "local_repository")

# pkg:maven/<group>/<artifact>@<version>, Socket patch <uuid>
socket_patch_local_repository(
    name = "socket_patch_<repository>",
    path = ".socket/vendor/maven/<uuid>",
)
```

with the same comment and `override_repo` as a hosted entry. The hub takes the jar of a
repository by its target `//file`, which is what the BUILD file gives it. Bazel's
`local_repository` (in `@bazel_tools` at 7.4.0, 7.7.2, 8.8.2 and 9.3.2) links to the directory
where it is, by its path from the workspace root: nothing is downloaded or copied, the
repository cache holds no copy of the jar, and a checkout builds patched with no host to ask.

- **What changes.** `MODULE.bazel`, the directory, one line of `.bazelignore` (below) and the
  vendor ledger, `.socket/vendor/state.json`. Commit all of it. `MODULE.bazel.lock` and
  `maven_install.json` stay as they are, as in hosted mode. No token is written anywhere.
- **`.bazelignore`.** A BUILD file under `.socket` is a package of the workspace (`bazel query
  //...` lists `//.socket/vendor/maven/<uuid>/file:file`), so the command names
  `.socket/vendor/maven` in the root's `.bazelignore`, under a comment line of its own, by the
  rules of [Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore). The build is the
  same with the line and without it.
- **Nothing checks the jar at build time.** An `http_file` checks a sha256; a repository over a
  directory has none to check, and Bazel builds whatever jar is committed there. The check is
  `socket-patch vendor --check`. It fails when the jar that Bazel builds is not, byte for byte,
  the vendored jar whose sha256 the ledger records; when `REPO.bazel` or `file/BUILD.bazel` is
  not the file socket-patch wrote; when the block no longer names the directory, or was changed
  by hand; and when the entry is one a build stops at or may pass without (no pinned hub takes
  the jar at that version any more, for which it names `socket-patch rollback <purl>`, or an
  rc file switches the entry off). Run it in CI. `socket-patch vex` hashes the same jar before
  it attests the patch. A later `vendor` takes the committed jar as it is only when the ledger
  records its bytes: any other jar at that path, also one that carries the patch's files, is
  replaced by the patch's own. `socket-patch repair` puts back a jar that is lost or changed,
  and with it the other files of a directory that was lost whole.
- **One entry per jar.** A vendored run puts its entry in the place of a hosted one for the
  same jar, and a hosted run in the place of a vendored one. The hosted run removes what
  vendored mode kept for the hub: the directory, its `.bazelignore` line and, for a patch that
  only the hub took, the ledger entry. Neither leaves both. Beside a Maven build the vendored
  tree of that build stays through a hosted run, as it does without the workspace. The entry
  of a later patch of the jar takes the place of the earlier one in the same way: the run
  that writes it removes each directory under `.socket/vendor/maven` that `MODULE.bazel` no
  longer names and no ledger entry records (`cleanup_failed` when it cannot).
- **A project that Maven or Gradle builds too.** That build is vendored exactly as without the
  workspace (the suffixed tree under `.socket/vendor/maven2`, the pom pin, and so on), and the
  hub gets a copy of the same jar in its own directory. The ledger entry is the Maven or
  Gradle one, and the hub's copy is that entry's jar byte for byte: `vendor --check` holds the
  copy to the same sha256, and the entry of the block to the rules above. A later `vendor`
  that finds the copy missing or changed, or the entry gone, writes them again and says so
  (`vendor_artifact_rebuilt`). The hub's directory has to survive the commit like the tree
  beside it: where a rule of the checkout makes git ignore it, the run writes nothing for
  the hub and warns `maven_bazel_hub_unpatched` with that rule.
- **The undo.** `vendor --revert`, `rollback` and `remove` take the entry out, then the
  directory, and the `.bazelignore` line goes with the last directory: every file is the one of
  before, byte for byte, but for a `.bazelignore` that was an empty file of yours, which is
  deleted with the last line, as for the Go lines. A `MODULE.bazel` that names the directory
  outside an entry of the block (a block changed by hand) fails the undo before anything is
  removed, because Bazel stops at a `local_repository` whose directory is gone.
  Beside a Maven or Gradle build the undo writes that build's files and `MODULE.bazel`
  together: one that cannot be written fails the undo with every file as it was, and the
  vendored tree, the hub's directory and the ledger entry go only after all of them are
  written. A run that is killed between two of those files has removed nothing and leaves
  `.socket/vendor/.commit-journal.json`: the next socket-patch command in the project
  finishes the files from it, and the undo run again removes the rest.
- **Where no entry can be written**, the reasons and codes are those of hosted mode below,
  but for `maven_bazel_download`: the jar is in the checkout, so an option about downloads
  does not stand against it. In a tree only Bazel builds the patch then fails with that code
  (exit 1, as a vendored refusal does) and nothing is written; beside a Maven or Gradle build
  that was vendored, it is a warning with that code and the patch is `applied`. A `vendor`
  over a hosted entry it would not replace is refused whole, before it asks any service, and
  the entry stays (`kept hosted: ...`). `--allow-vendored-in-bazel` does not lift these
  declines: they say that no entry could be shown to work, and there is nothing else to
  write for a hub.

Everything is read from the checkout: the root `MODULE.bazel` and the files it includes, for
the tags of the `maven` extension of `rules_jvm_external` under whatever name the file gives
the ruleset and the extension (a hub is the `install`, `artifact` and `from_toml` tags of one
`name`); the lock each hub names with `lock_file` (format 2 or 3, up to 16 MiB, each lock once
for all the hubs that name it; each other file up to 1 MiB); `.bazeliskrc`, `.bazelversion`, `MODULE.bazel.lock` and `.bazelrc` with the files
it imports (`import`, `try-import` and `try-import-if-bazel-version`, whose condition is not
evaluated; a path under `%workspace%/`, or a relative one, which is read from the Bazel root).
An rc file is read as Bazel reads one: a `\` before a line break joins two lines, a `#`
outside quotes starts a comment, a word loses its quotes and the `\` before an escaped
character, and the first word of a line is its command, not an option.
Nothing is evaluated and no Bazel is run. When the project is in
no Bazel workspace (the rule is under
[Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)), or no hub holds the artifact
as a jar without a classifier at the patch's version and every hub was read, nothing is read
further, said or written: the run is the one it was.

A hosted `scan` at the Bazel root takes the jars that the pinned hubs fetch for packages of
the project, beside the ones it finds installed, so it finds their patches in a tree that has
no `pom.xml` and no Gradle build. A hub's jar is the one without a classifier of an artifact in
the hub's lock, when the lock has a sha256 for it, does not skip it, and lists it under a
repository (or takes it from the Maven local repository under `m2local`). Its version is the
lock's: the one Bazel builds, whatever a `pom.xml` beside the hub selects. A jar whose
repository has no known name is a package too: a patch found for it gets no entry, and
`maven_bazel_artifact` below says why.

- **In the output.** Such a package counts in `scannedPackages`, and unless a crawl found that
  version installed also in `lockfileOnlyPackages`, with `notInstalled` on its `packages[]`
  entry. A hosted `get <advisory>` keeps the releases that a pinned hub fetches the same way,
  and names a hub that was not read only when the advisory has a patch of a Maven artifact.
- **What was not read.** No jar is guessed. When something of the hubs could not be read with
  certainty (a hub without a `lock_file`, a lock or a tag that cannot be read, a `maven_install`
  of a `WORKSPACE` file that Bazel may read, a block that was changed by hand), the scan says so
  once, with the file, the line and the reason: `maven_bazel_hub_not_read` in `warnings[]`, a
  `Warning:` line for a person, who reads "No packages found (see the warning)." when there is
  no package at all. The jars of the hubs that were read are still looked up. A patch found
  for one of them gets no entry while the doubt stands (`maven_bazel_not_pinned` or
  `maven_bazel_unreadable` below). The warning is for a workspace that has to do with the
  ruleset: a call in `MODULE.bazel` or a file it includes names `rules_jvm_external`, the
  `WORKSPACE` file calls `maven_install`, or a `maven_install.json` lies at the Bazel root. In
  another Bazel workspace a file that cannot be read is about no hub, and the scan is the one
  without the workspace. The block of hosted mode in `MODULE.bazel` is a fourth such sign. A
  hub that is declared only in a file that could not be read, in a workspace with none of
  the four, is not scanned, and the scan does not say so: `get <purl> --mode hosted` and
  `apply` warn there (`maven_bazel_unreadable` below).
- **How much is read.** A scan takes its packages from up to 64 MiB of hub locks in one
  workspace. The first lock that does not fit is not taken, no lock after it is read, and the
  warning above names it ("the locks of the workspace are larger than 64 MiB in all"). That
  bound is the scan's alone: a patch that is found is pinned as `get <purl>` pins it, which
  reads each lock it needs up to 16 MiB.
- **A stale entry.** When the lock of a hub moves on (a version bump, an artifact that was
  removed), the entry for the release it held is stale: Bazel stops at it ("does not generate
  repository"). A hosted scan takes such an entry out as `socket-patch rollback <purl>` does,
  before it pins the patch of the release the lock holds now. It reports a `rolledBack` event
  (`verified` in a dry run) with the reason `maven_bazel_entry_stale`, and a person reads a
  `Note:` and "Restored <purl> to its upstream registry entry". With the last entry the block
  goes, and `MODULE.bazel` is the file of before its first patch. An entry is stale only when
  every hub was read and none fetches the jar at the entry's version: while something is in
  doubt it stays. The `socket.yml` policy holds such an entry as it holds a package of the
  run: a scan of a root that the policy filters, or one whose policy filters the package,
  leaves it. Only the entry goes. A pin of the same patch that another build of the checkout
  holds stays (a `pom.xml`; the hosted Gradle pin, also where the Gradle build has no such
  artifact), since nothing in the checkout says that the other build is done with the
  release: `socket-patch list` shows it and `socket-patch rollback <purl>` takes it out.
  While a Gradle pin of the old release stays, the Gradle lane declines a patch of another
  release of the artifact (`redirect_gradle_version_conflict`); the entry of the block is
  written all the same.
- **Beside another build.** A hub's jar with a patch is a patch of the run like any other, so a
  hosted scan writes for it what `get <purl> --mode hosted` writes in that checkout. Beside a
  Gradle build that is the Gradle pin too (`settings.gradle` and three files under
  `.socket/gradle/`, with the warnings of that pin), whether or not the Gradle build has the
  artifact. Beside a `pom.xml`, the pom lane pins the release Maven selects and says of any
  other what it always says: `redirect_maven_version_not_selected` where Maven selects another
  release, `redirect_maven_selection_undetermined` where it cannot tell. Those two speak of
  `pom.xml` alone: the hub's jar has its entry.
- **A root above other projects.** A bare `scan` covers the project directories below `--cwd`,
  and `--cwd` when it is a project. The root of a Bazel workspace needs no lockfile or build
  file of its own for that: a hosted scan covers it, under the heading `== . ==`, when its hubs
  have jars, something of them was not read, or the block has a stale entry. That section is a
  scan of `--cwd` like any other: it also counts the packages a crawl from the root finds
  installed in the projects below.
- **Not for another scan.** A scan in vendored or agent mode, one whose `--ecosystems` leaves
  Maven out, a `--global` one, and one of a project below the Bazel root take no package from a
  hub, give no `maven_bazel_hub_not_read` and take no stale entry out: their packages are those
  of the scan without the workspace.

A hosted run writes no entry where it cannot show from the checkout that the block works. It
then gives one warning, which says why and that the Bazel build keeps the upstream jar. In a
tree that only Bazel builds the patch is `skipped` (`redirect_unconfirmed`) and the warning
stands in the place of `redirect_maven_no_pom`; beside a `pom.xml` or Gradle pin that landed,
the patch is `applied` and the warning stands beside it. The exit code is 0 either way.

The last sentence of the warning says what the block of the root holds for the jar, also for a
project below the root, whose warning names the file as "the MODULE.bazel at the root":

- nothing: "socket-patch wrote nothing to MODULE.bazel for it, so the Bazel build keeps the
  upstream jar";
- the entry of this patch, from an earlier run: that entry stays, the patch is `applied`, and
  the warning ends "socket-patch left the entry that MODULE.bazel holds for it as it is". When
  the reason is one that leaves an entry without effect (`maven_bazel_no_effect`: an rc file
  that switches the block off, a `maven.override` of the jar), the patch is not `applied`, and
  the warning goes on "and while that stands the entry has no effect: the Bazel build keeps
  the upstream jar";
- the entry of another patch of the same jar: it is not this run's to take out, and the
  warning ends "socket-patch wrote nothing to MODULE.bazel for it: the entry of patch <id>
  remains there, and where the block is in effect the Bazel build takes that patch's jar".

| Code | When |
|---|---|
| `maven_bazel_not_at_root` | The project is below the root of its Bazel workspace. The block belongs in the root's `MODULE.bazel`: run the command there. |
| `maven_bazel_not_pinned` | A hub has no `lock_file` (also one that only `maven.artifact` or `maven.from_toml` tags make): Bazel resolves its jars when it builds. Also beside a pinned hub that holds the artifact, because the hub without a lock may build the upstream jar. Give it a `lock_file` and pin it. |
| `maven_bazel_unreadable` | Something could not be read with certainty: a `maven.install` whose `name` or `lock_file` is not a plain string, `install` tags of one hub that name different locks, a construct of `MODULE.bazel` the reader does not follow, a lock that is missing, empty, not format 2 or 3, larger than 16 MiB or no JSON, a `WORKSPACE` file that calls `maven_install` while Bazel may read it, a hub on a `use_extension` with `isolate`, an rc file that cannot be read (also one that an import takes from outside the workspace by a relative path, and one with a line whose reading Bazel's own source calls an oversight: a quote that is never closed, a `\` with nothing after it; the warning names the line), a `MODULE.bazel` that is a symbolic link, or a block that was changed by hand. |
| `maven_bazel_release` | The Bazel or the ruleset release is not known to be one the block works with. Bazel: `.bazeliskrc` or `.bazelversion` names a release before 7.4.0, or neither names a release of three numbers and `MODULE.bazel.lock` is missing or older than the format Bazel 7.5.0 writes (add a `.bazelversion`). Ruleset: `MODULE.bazel.lock` does not hold the `source.json` of exactly one rules_jvm_external release (build once), that release is not one of 6.4 to 7.2 (update socket-patch), or the lock holds another release than `MODULE.bazel` now takes: an older one than its `bazel_dep` asks for, or any other than the one a `single_version_override` of the ruleset pins (build once). Versions are compared as Bazel compares them (`7.2` is below `7.2.1`). The `bazel_dep` line alone is not taken: Bazel can select a newer release, and a `single_version_override` with a version that the lock agrees with can pin an older one. An `archive_override`, `git_override`, `local_path_override` or `multiple_version_override` of the ruleset, and a `single_version_override` whose version is no plain string, leave the release unknown: the warning names the override's line. |
| `maven_bazel_artifact` | The repository of this jar has no known name (a character other than letters, digits, `.`, `_` and `-` in its group, artifact or version), the lock lists no repository for the jar (it comes from the Maven local repository under `m2local`), or the patch comes without its served version or a sha256. |
| `maven_bazel_no_effect` | The build would pass on the upstream jar with the block in place: the root has a `maven.override` for the artifact, or an rc file of the checkout names `--ignore_dev_dependency` without switching it off, or names `enable_bzlmod` other than switched on (`--noenable_bzlmod`, `--enable_bzlmod=false`, and Bazel's other words for it: `0`, `no`, `f`, `n`, in any case) while the checkout names no Bazel 9 or later. |
| `maven_bazel_download` | Hosted mode only. An rc file of the checkout names a downloader config, `--repository_disable_download` or `--vendor_dir`: Bazel may not be able to download the patched jar. Vendored mode keeps the jar in the checkout. |

A vendored run that writes no entry for a jar a hub builds leaves the block as it is: a hosted
entry that is there stays, and the Bazel build keeps the patched jar. Beside a Maven or Gradle
build it warns, once per artifact, with the code and the reason of the table, or with
`maven_bazel_hub_unpatched` when it could have written the entry and vendored nothing for the
package (the Maven or Gradle build failed first). It also warns `maven_bazel_no_effect` for
an entry that is there and that the checkout leaves without effect: the Bazel build takes the
upstream jar past it. A dry run warns of the declines alone.

Agent mode patches no hub, and leaves the block as it is. An `apply` that has a Maven patch
(also `get` and `scan` in agent mode) reads the same files and says when a hub builds the
artifact:

- `maven_bazel_hub_unpatched`: a pinned hub fetches the jar of the artifact at the patch's
  version, and the block holds no entry for it. One warning per artifact names the lock, the
  hub, the file and line of its `maven.install`, and the hosted command that patches a pinned
  hub. The events, the exit code and every file the command writes are those of the same run
  without the workspace.
- `maven_bazel_unreadable`: whether a hub builds the jar could not be told, for one of the
  reasons above that concern reading the hubs. The warning names the file, the line and the
  reason.
- Nothing is said, in any mode, of a jar that no hub fetches in a workspace that has nothing
  to do with the ruleset (the four signs under "What was not read" above) and whose files
  were all read: there an `include` of a file that does not exist, and a statement other than
  an `include` that the reader does not follow, are about no hub, and the run is the one
  without the workspace. A file that is there and was not read as a whole (not UTF-8, over
  1 MiB, a link out of the workspace, text the reader cannot parse, a `WORKSPACE` file that
  cannot be read) may be the one that names the ruleset, and keeps the warning. So does the
  file of an `include` that the reader does not follow: Bazel 9 takes
  `include("//:x.MODULE.bazel", dev_dependency = True)`, and that file is not read.
- Nothing is said for a jar the block patches, under `--global`, and by a `vendor` whose
  `--ecosystems` leaves Maven out.

`socket-patch vex` and `--vex` say `affected` of an artifact whose patch the hub does not
take, whichever mode holds it: an installed jar that agent mode patched, a pin of a
`pom.xml` or a Gradle file, a copy vendored for such a build, while a pinned hub fetches
the jar at that version and the block holds no entry of that patch for it, or holds one
that does not reach the hub because the hub's `use_extension` is isolated. The statement
names the lock, the `maven.install` and its line, and the command of hosted and of vendored
mode that patches the hub or, where those modes write no entry, the code of the table above
with its reason ([Bazel workspaces: VEX](#bazel-workspaces-vex)). So the document after a
command that gave such a code still says `affected`. It is about the hub that fetches the
jar, also beside another hub that was not read, where the first warning above is given.
It stays `not_affected`, as without Bazel, where that hub is in doubt (an override of the
artifact, a block that was changed by hand and still overrides a repository) and where the
checkout does not say that Bazel reads `MODULE.bazel` as it stands (a Bazel before 7.0, a
`WORKSPACE` file beside no named release, an rc file that names `enable_bzlmod` or
`--ignore_dev_dependency`).

The Bazel release is the one that `.bazeliskrc` (`USE_BAZEL_VERSION`) or else `.bazelversion`
at the Bazel root names, read as bazelisk reads them: the last `USE_BAZEL_VERSION` line counts,
without the blanks around the name and the value, and an empty one leaves it to the first line
of `.bazelversion`, taken as it is written. Only one release of three numbers (`9.3.2`) names a
release: with `latest`, `9.x`, a release candidate, a fork's release, or a file that cannot be
read, the `WORKSPACE` file counts as one Bazel may read, and the Bazel release is taken from
`MODULE.bazel.lock`.

Limits:

- Not patched: a hub without a lock, a `maven_install` of a `WORKSPACE` file, Bazel before
  7.4.0, rules_jvm_external before 6.4 or after 7.2, and a hub in agent mode. Each is said as
  above.
- Vendored mode, beside a Maven or Gradle build: the hub gets its jar only in a run that
  vendored the patch for that build. An artifact that the build does not use at the patch's
  version (`vendor_maven_version_not_selected`) and the hub does is skipped as before; hosted
  mode patches that hub. A `vendor` there does not eject a hosted pin that only the block
  wires: the entry stays hosted, unless the same run vendors that patch for the Maven or
  Gradle build (a patch of the manifest, or a pin that the build's own files hold too). The
  hub's entry is then the vendored one, and `vendor --revert` takes it out. And
  `socket-patch vex` hashes the jar of the Maven or Gradle tree, as before, not the hub's copy
  of it, which `vendor --check` holds to the same bytes.
- Not looked at: a patch of a jar with a classifier, or of another packaging than `jar`. A lock
  names the plain jar by group and artifact alone, so such a patch gets no entry and no word
  about the hub: the run is the one without the workspace.
- A hosted `scan` at the Bazel root finds the artifacts of the pinned hubs and takes a stale
  entry of hosted mode out; `rollback` and `remove` take out a stale entry of either mode.
  `get <purl> --mode hosted` pins the purl it is given and leaves a stale entry of another
  release where it is, so the build still stops there until one of those three ran.
- A vendored `scan` does not look for the artifacts of a hub: it vendors a hub's jar when the
  package is one it found elsewhere (a `pom.xml`, a Gradle build). `get <purl> --mode vendored`
  takes any purl, and `vendor` takes the patches of a manifest and, in a checkout that only
  Bazel builds, the hosted patches of the block: there a hosted `scan` and then `vendor`
  vendor what the hubs build. No scan takes a stale entry of vendored mode out: `vendor
  --check` names it, and `rollback` or `remove` take it out with its directory.
- The in-memory hosted engine (GitHub App) reads no hub and writes no block.
- Not seen: a hub or a `maven.override` that another Bazel module declares (its hub takes the
  root's entry where it pins the same version, so an entry that is stale for the root's hubs
  may still patch that one: a hosted scan takes it out all the same), a hub that the root only
  takes with `use_repo` and other modules fill, a `maven_install` inside a function of a `.bzl`
  file, a jar that reaches Bazel without a hub (`http_jar`, a checked-in jar, the target of a
  `maven.override`), what the command line or an rc file outside the checkout tells Bazel
  (`--ignore_dev_dependency`, `--override_repository`; the machine's and the home directory's
  rc files, and one that an rc file imports by an absolute path), a second `override_repo` or
  `inject_repo` of the same repository outside the block, and a `USE_BAZEL_VERSION` of the
  environment or of the `.bazeliskrc` in the home directory, which a bazelisk asks before
  `.bazelversion`.
- A scanner that reads only `maven_install.json` keeps reporting the advisory: the lock names
  the upstream version on purpose. The patch shows in `MODULE.bazel` and in `socket-patch vex`.
- An agent `get` that fails before it patches anything says what it said before: in a tree
  that only Bazel builds that is `package_not_installed`. A vendored `get` of a jar that no hub
  builds there fails with `vendor_jvm_shape_unsupported`, as before. So does a `vendor` that is
  refused before it vendors anything (a ledger that cannot be read, or one that git ignores).
- `socket-patch vex` holds every Maven patch to the hubs (above), and a `maven_install.json`
  names no project. So a project of the workspace that Maven or Gradle builds and Bazel
  does not gets `affected` too, beside a hub that pins the same artifact at the same
  version. `--no-bazel` is for the repository that ships what Maven or Gradle builds, and
  [`SOCKET_NO_BAZEL=1`](#bazel-workspaces-a-project-that-bazel-does-not-build) for the
  project that Bazel does not build at all.

## Bazel workspaces: Cargo

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

A crate_universe hub of rules_rust (`crate.from_cargo` in `MODULE.bazel`, `crates_repository`
in a `WORKSPACE` file) builds its crates from the `Cargo.toml` files and the `Cargo.lock` it
names. Its tool, cargo-bazel, links what stands beside each of those `Cargo.toml` files into a
directory of its own, writes a root manifest of its own there and runs cargo there. Of the
cargo configs of the checkout that cargo gets one: the file the hub names as `cargo_config`,
and none when the hub names none (rules_rust 0.56.0 and 0.75.0). The hub of the rules_rust
README names none.

Hosted mode pins a crate in three files: it defines a registry in the project's
`.cargo/config.toml`, names it on the dependency in `Cargo.toml`
(`registry = "socket-patch-<uuid>"`) and repoints the entry of `Cargo.lock`. On a hub with
`cargo_config = "//:.cargo/config.toml"` the next `bazel build` builds the patched crate, and
vendored mode builds patched there too (both tested on real Bazel 9.3.2 and 8.8.2 with
rules_rust 0.75.0 and on 7.7.2 with 0.56.0, for a hub without a cargo-bazel lock).

A hub that reads the manifest and not that config fails on the pin, and every `bazel build`
that needs the hub fails with it:

```
error: failed to parse manifest at .../Cargo.toml
Caused by:
  registry index was not found in any configuration: `socket-patch-<uuid>`
```

So in a Bazel workspace `scan --mode hosted` and `get --mode hosted` write no pin for a crate
while such a hub is in the way. Nothing is written for the crate, it is `skipped`
(`redirect_unconfirmed`), the exit code is 0 as for the other crates hosted mode leaves out,
and one warning per crate says why (`redirect_cargo_bazel_config_unread`):

```
Warning: cfg-if@1.0.4: the rules_rust hub at MODULE.bazel:10 reads the Cargo files of this project, and it names no `cargo_config`. cargo-bazel hands the cargo it runs no cargo config but the one its hub names, and without .cargo/config.toml, where hosted mode defines the patch registry, that cargo fails on the pinned Cargo.toml (`registry index was not found in any configuration`) and `bazel build` with it; dependency skipped (nothing rewritten). Commit .cargo/config.toml (where the project has none, create it with a comment line in it: `rollback` deletes a config it leaves empty, and a hub that names a missing file fails), give the hub `cargo_config = "//:.cargo/config.toml"`, the label of that file as one string, and run this command again; or use `--mode vendored`, which commits the patched crate and needs no registry
```

The two ways on, both tested on the hub of the README on the three releases, from the refused
scan to the patched build:

- Commit `.cargo/config.toml` and give the hub the attribute, then run the same command: it
  pins the crate, and the build is the patched one. The file comes first. A project that has
  none creates it with a comment line in it: a hub that names a missing file fails, and
  `rollback` deletes a cargo config it leaves empty, which a comment line prevents. The
  warning writes the label in the package of the hub's own labels: for a hub that names
  `//:svc/app/Cargo.toml` it is `//:svc/app/.cargo/config.toml`.
- Use `--mode vendored`. It commits the patched crate under `.socket/vendor/cargo`, points a
  `[patch.crates-io]` entry at it and needs no registry.

Where the reason is a line that may hide a hub, the hub that is seen may name the config
already, and there may be no other. The warning then names that line and no attribute:

```
Warning: cfg-if@1.0.4: MODULE.bazel:17: `crate` is used other than to call a tag, so a rules_rust hub that socket-patch cannot read may take the Cargo files of this project. [...] dependency skipped (nothing rewritten). Write that line as the call of a tag (`crate.from_cargo(...)`) or as `use_repo(...)` and run this command again: it then pins the crate, or names the hub that is in the way; or use `--mode vendored`, which commits the patched crate and needs no registry
```

A hub that names the config is still in the way while that file is there and holds nothing
but white space. The pin would be written into it, a later `rollback` would delete the file it
leaves empty, and the hub would fail on the missing file. The warning asks for a comment line:

```
Warning: cfg-if@1.0.4: the rules_rust hub at MODULE.bazel:10 reads the Cargo files of this project and names .cargo/config.toml, which holds nothing: the `rollback` of a pin deletes a cargo config it leaves empty, and the hub then fails on the missing file, and `bazel build` with it; dependency skipped (nothing rewritten). Put a comment line in .cargo/config.toml and run this command again; or use `--mode vendored`, which commits the patched crate and needs no registry
```

A vendored crate that a hosted scan would take over stays vendored and patched
(`redirect_takeover_kept_vendored`). A pin that an earlier run wrote stays as it is: the
command reports it applied, as before, and writes nothing. On such a hub that build is
failing already: give the hub the attribute, or `socket-patch rollback`.

Everything is read from the checkout, and nothing is evaluated: `MODULE.bazel` and the files
it includes, for the `from_cargo` tags of the `crate` extension of rules_rust
(`//crate_universe:extensions.bzl`, and `extension.bzl`, which hands it on) under whatever
name the file gives the ruleset and the extension; the `WORKSPACE` file, for calls of
`crates_repository`, also under the name a `load` of that file gives the rule; `.bazeliskrc`
and `.bazelversion`, for the Bazel release; and the cargo config a hub names, for whether it
holds anything.

- A hub concerns the project when a label of its `cargo_lockfile` or its `manifests` is the
  project's `Cargo.lock`, its `Cargo.toml` or the `Cargo.toml` of a workspace member below
  it. `@<name of the root module>//` is the checkout, and so is `@<name>//` in a `WORKSPACE`
  file whose `workspace(name = "<name>")` says so. Where that name is not written out as a
  string, any `@name//` label of a lock or a manifest may be the checkout, and none is taken
  for the checkout as a `cargo_config`. A label of another repository is no file of the
  project.
- A hub that concerns the project is in the way unless its `cargo_config` is one string, the
  label of the config hosted mode writes: the project's `.cargo/config.toml`, or its
  `.cargo/config` where the project has that file. Another config is not enough, whatever it
  holds: the registry is defined in the project's own, and the settings of the other file
  belong there. A list of one label is not one string.
- A reading that is not certain withholds the pin where a hub, or a use of the extension
  through a name bound to it, is seen: a patch that waits for one line of yours weighs less
  than a build that fails.
  - A `cargo_lockfile` or `manifests` that is not written out as a string or a list of strings
    (a constant, a concatenation, an attribute left to `**`): the hub may read the project's
    files. Its warning says "may read".
  - A `cargo_config` that is not written out as one string is not taken for the right file.
  - A call that is not a statement of its own (in a conditional, in a comprehension) counts:
    it may run.
  - A use of the extension that may hide a call (the name bound to it used for anything but
    a tag or `use_repo`): a hub that cannot be read may take the project's files. The warning
    names the line to rewrite.
  - A `crates_repository` of the `WORKSPACE` file counts when no `crate.from_cargo` hub of the
    module files concerns the project, unless `.bazeliskrc` or `.bazelversion` names Bazel
    9.0.0 or later, which never reads that file. Bazel 7 reads it beside the module files, and
    Bazel 8 when it is told to. So a `WORKSPACE` file that a move to Bzlmod left behind can
    withhold a pin on Bazel 8 where the module files make no hub for the project: give its
    call the attribute, or delete the call.
- Nothing changes where no hub is seen to concern the project: in no Bazel workspace (the rule
  is under [Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)), in a workspace
  without a crate_universe hub, for a hub that names the config, for a hub whose labels are all
  written out and name other files (another project of the checkout, another repository), and
  for a tag of the same name of another ruleset. The run is then the one it was: the same
  output, and the same files byte for byte.

Limits:

- Not seen, so that the run is the one it was and a hub without the config fails as before:
  - a hub that another Bazel module declares;
  - a `crates_repository` inside a `.bzl` file that the `WORKSPACE` file loads, or called
    under a name that no `load` of the `WORKSPACE` file gives it;
  - where no hub is seen: a tag called on `use_extension(...)` itself, with no name bound to
    it; a `MODULE.bazel` that cannot be read (a link that leads out of the Bazel root, a file
    past the reader's bounds); and what else the module files hide from every reading (a file
    they include that cannot be read, a `use_extension` that is not written out);
  - what Bazel is told by flags and rc files. None is read, in the checkout or outside it:
    `--noenable_bzlmod` has Bazel read the `WORKSPACE` file in place of module files that make
    a hub;
  - a Bazel root above a project that is in no git checkout: there only the project's own
    directory is looked at for a workspace file.
- Not read: a project the in-memory hosted engine rewrites. It is handed the project's files
  and reads no Bazel file, so its run is the one it was.
- Not looked at: `crate.from_specs` hubs, which take no `Cargo.toml`, and `crates_vendor`
  targets.
- A hub with a cargo-bazel lock (`lockfile`) asks for a repin after every change of
  `Cargo.lock`, a pin of either mode included (`CARGO_BAZEL_REPIN=true bazel build ...`). That
  is the ruleset's own rule, and this check does not look at it.
- `socket-patch vex` attests a hosted pin from the three files alone. It does not look at the
  hub.
- A hub that names a cargo config which is not there yet gets the pin, which creates the
  file. A later `rollback` deletes the file again, and the hub fails on the missing file as it
  did before the pin. Create the file with a comment line in it first.

## Cargo: shared registry cache

Agent mode patches the crate in place wherever the crawler finds it. For a non-vendored
crate that means the **shared** `$CARGO_HOME/registry` cache: the patch affects every
project on the machine, and is silently reset by `cargo clean` or a cache prune. Use
`--mode vendored` for a project-local, committable patch. With `CARGO_HOME` unset the
cache is `<home>/.cargo/registry`, with `<home>` found the way cargo finds it: `HOME`
(`USERPROFILE` on Windows), then, on Unix, the account's passwd entry, so a run with
`HOME` unset or empty still patches the copy cargo builds.

The cache holds one extracted copy of a crate per registry index directory under
`registry/src` (cargo 1.70–1.84 and cargo 1.85+ use different ones), so two toolchains
sharing a `CARGO_HOME` each build their own copy. `apply`, `apply --check`, `vex` and
`rollback` cover every copy: an unpatched one fails the check and keeps `vex` from
attesting the patch.

Nothing deletes a crate from the cache when the project stops using it, so the
patch record stays the only way to restore that copy. `scan --mode vendored` moves the
record to the vendor ledger when the patch is unchanged. When vendoring a different
patch for the same crate, `scan`, `get` and standalone `vendor` restore matching
files before replacing the old entry (`cargo_cache_copy_restored`). A pending or
unavailable upgrade that keeps the old entry leaves the cache alone. If the old
record lives only in the vendor ledger, a failed restore blocks the upgrade. If the manifest still owns
the patch, a failed restore keeps that record alongside the new vendored patch
for a retry.

The restore checks crates.io caches and the project's configured `cargo vendor`
directory. If the files in a directory source are already original, the restore
still checks `.cargo-checksum.json` in case an earlier attempt stopped before
updating it. A config above the checkout prevents directory lookup. If no
crates.io copy exists, matching patched files in another registry may belong to
a mirror that agent mode patched. The command keeps the record and reports the
location so you can check it. It never rewrites that registry's files.
`rollback`, `remove` and `vendor --revert` restore matching files before undoing
the vendored patch. Agent mode keeps any files whose patched hashes it still
records, even under another patch UUID. The commands download originals when `.socket/blobs`
no longer holds them. When the files can't be had (`--offline`, or the patch API is
unreachable) the undo fails and leaves the vendored patch in place: run it again
online. In agent mode, `scan --prune` / `--sync` keep the record of a crate the lock no longer
resolves while its cache copy is still patched (`cargo_cache_patch_kept`;
`socket-patch rollback <purl>` restores the copy and drops the record).

Cargo never re-checks a registry or `cargo vendor` crate's source files: it reuses the
crate's compiled artifacts while the package id is unchanged. So after `apply` or
`rollback` changes a crate's bytes, socket-patch deletes that crate's fingerprints
(`.fingerprint/<crate>-<hash>/`, or `build/<crate>/<hash>/fingerprint/` in the newer
build-dir layout; every version, profile and target triple) in the
project's build directories, and the next `cargo build` recompiles it and relinks its
dependents. Those directories are `CARGO_TARGET_DIR` / `CARGO_BUILD_TARGET_DIR`,
`CARGO_BUILD_BUILD_DIR`, `build.target-dir` / `build.build-dir` from the project's
`.cargo/config.toml` files and `$CARGO_HOME/config.toml`, and `<workspace root>/target`.
A fingerprint that can't be removed, or a `build.build-dir` using
`{workspace-path-hash}`, adds a `cargo_build_cache_stale` warning that names the crates
to `cargo clean -p`. Other projects that share the registry cache keep their own build
caches: run `cargo clean -p <crate>` there too.

Run `cargo fetch` before `apply` on a fresh checkout or CI runner. Cargo unpacks a
locked crate into `registry/src` only when it fetches or builds, so on a cold or pruned
cache there is nothing to patch, and the next `cargo build` would compile the pristine
crate. `apply` therefore treats a crate that `Cargo.lock` resolves but that is not
unpacked as not installed, not as a calm lockfile-only skip: a run where no targeted
patch matched exits 1 and names `cargo fetch` as the remedy.

Agent mode patches only crates that `Cargo.lock` takes from a registry. When the lock
takes a crate from a path, a git repository, a `[patch]` entry or a `[replace]` entry
(a registry entry whose `replace` key names the copy cargo builds), cargo never builds
the registry cache's copy, even if another project left one there. So `apply` doesn't
patch that copy, and `vex` doesn't attest it (#506). A user-authored `[patch]` or
`[replace]` entry is reported as `user_patch_conflict`, unless `--allow-patch-conflicts`
lets apply try it. That case, a git dependency and a `path` dependency are reported as
`package_not_installed`. A run where no targeted patch matched exits 1.

Hosted and vendored mode need a readable `Cargo.lock` to choose a new crate version.
The registry cache can contain releases that other projects built. Picking one
could change this project's build or add a crate it never uses. Without a usable
lock, a hosted or vendored `scan` skips cached crates and warns once
(`cargo_no_lockfile`), including when it selects the mode automatically. Run
`cargo generate-lockfile` if the lock is missing. Restore or repair a broken lock
before retrying. If the warning names an unreadable `Cargo.toml`, repair the
manifest first. Agent mode is unchanged.

A library that omits `Cargo.lock` from version control can still check, update
and revert a crate it already vendors through a Socket `[patch]` entry in
`Cargo.toml` or the project's legacy Cargo config. A copy or vendor ledger record
without that entry does not qualify. A lockless scan warns and leaves such records
alone. Vendoring a new crate without a lock, or any crate with
a broken lock, fails with `cargo_no_lockfile`.

Without a lock, hosted mode leaves a pin in place but cannot check whether
another dependency also builds an unpatched copy. An explicit `get` reports
`redirect_cargo_no_lockfile` and neither confirms nor updates the pin. If
the registry definition is missing, Cargo cannot load the manifest to generate
the lock. Run `get <uuid> --mode hosted` for that same patch to restore its
`[registries.socket-patch-<uuid>]` block or a missing `index` in that block.
In a workspace, all existing Socket pins for this crate must name that
patch. Any unpinned declarations stay unpinned. Without a lock, `get`
leaves an existing index, dotted keys and inline tables unchanged. If Cargo still
cannot use the registry, restore the matching Cargo config entry from the
project before running `cargo generate-lockfile`.

## Cargo: vendored wiring in Cargo.toml

Vendored mode (v5+) wires a patched crate with a `[patch.crates-io]` path
entry in the **workspace-root `Cargo.toml`** (the manifest beside the
`Cargo.lock` it detaches) plus the lock surgery that drops the crate's
`source`/`checksum` and records the copy's **tagged version**:

```toml
[patch.crates-io]
cfg-if-socket-9f6b2c4e = { package = "cfg-if", path = ".socket/vendor/cargo/<uuid>/cfg-if-1.0.4" }
# a second vendored version of the same crate (needs cargo 1.45+):
cfg-if-socket-0a1b2c3d = { package = "cfg-if", path = ".socket/vendor/cargo/<uuid2>/cfg-if-0.1.10" }
```

```toml
# Cargo.lock
[[package]]
name = "cfg-if"
version = "1.0.4+socket.<uuid>"
```

- **Build before committing.** Cargo builds a path dependency as local
  code. Registry crates get `--cap-lints allow` by default. When Cargo
  switches to the vendored path, warnings become visible and a denied
  lint or `-D warnings` can fail the build. The CLI reports
  `cargo_vendored_lints_uncapped` when it adds the wiring, including
  when a previous copy was still on disk. A dry run previews the note.
- **Tagged versions.** The vendored copy's own `Cargo.toml` version is
  rewritten to `<version>+socket.<uuid>` (a version with build metadata
  keeps it: `2.0.1+zstd.1.5.2` → `2.0.1+zstd.1.5.2.socket.<uuid>`), and the
  detached lock entry carries the same tagged version — the lock cargo
  itself writes for the tagged copy. Cargo ignores build metadata when
  matching requirements, so `1.0.4`, `=1.0.4`, `1`, `^1` in any dependent
  still select the copy. The lock alone therefore names the patch uuid of
  the copy cargo builds (a `[patch]` override elsewhere changes the locked
  version), and stripping the tag gives the purl version. Every lock
  reference that spells the version (`"cfg-if 1.0.4"`, v1's full ids) is
  rewritten with it, in lock formats v1–v4; a lock that cannot be kept
  consistent refuses with `cargo_lock_untaggable` before any write.
  **The patched crate sees the tag in `CARGO_PKG_VERSION`** — e.g. a
  vendored binary crate's `--version` output shows it; requirement
  matching (`semver::VersionReq`) is unaffected, but string comparisons
  and equality / ordering on a parsed `semver::Version` (which compares
  build metadata) see it. Revert restores the original lock byte for
  byte — including when you later lock your own same-version path crate
  beside the copy: that entry is left alone and the registry entry comes
  back under its full id, as cargo writes it. Copies and locks vendored
  before tagged versions are tagged by the next re-run or `repair`
  (`cargo_version_tagged`; a dry run says "would tag"). For VEX, an
  untagged detached lock entry counts only beside an untagged (pre-tag)
  copy, and a copy whose `Cargo.toml` is tagged for another uuid than its
  path is dead wiring.
- **Why the manifest.** Socket's scanners already ingest `Cargo.toml`, so
  the patch uuid in the path is recoverable for SBOM annotation without
  uploading `.cargo/config*` (which can hold registry tokens), and manifest
  `[patch]` builds on cargo older than 1.56, the floor of config-file
  `[patch]` (proven by the old-toolchain e2e tests, which build and run
  the patched copy with no network on the cargo 1.41 and 1.56 docker
  images — the CI `cargo-old-toolchains` leg; without the images a local
  run falls back to type-checking on rustup toolchains).
  **Two vendored versions of ONE crate need cargo 1.45 or newer.** Cargo
  before 1.45 resolves every source-less `Cargo.lock` entry for a crate
  through ONE `[patch.crates-io]` path — the entry whose KEY sorts last —
  so with two vendored versions one of the two lock entries is pinned to
  the other version's copy and `cargo build --locked` fails closed with
  ``patch for `<crate>` … did not resolve to any crates``. A populated
  crates.io index in `$CARGO_HOME` does not help; whether a given pair of
  patch uuids happens to build there is an accident of how their keys
  sort. The floor was measured on one two-version fixture in both key
  orders (`cargo check --locked --offline`, empty `$CARGO_HOME`): 1.41.1,
  1.42, 1.43 and 1.44 refuse the adversarial order; 1.45, 1.49, 1.53, 1.56
  and current stable resolve either order, each lock entry to its own copy.
  Vendoring a second version of a crate therefore warns
  (`cargo_multi_version_old_cargo`) unless the project's `rust-version`
  (its own, or `[workspace.package]`'s through `rust-version.workspace =
  true`) or `rust-toolchain[.toml]` promises cargo 1.45+ — socket-patch never runs
  `cargo`, so those files are the only signal it has. On an old cargo,
  `cargo build --offline` from an empty `$CARGO_HOME` is enough; without
  `--offline` it loads the crates.io index first and fails when that is
  unreachable. Current stable needs neither. A SINGLE vendored version
  still builds on 1.41. Each clause is asserted by the old-toolchain e2e
  test, in both directions, with the adversarial key order.
- **Keys.** Always the Socket-owned `<name>-socket-<first 8 hex of the
  uuid>` with `package = "<name>"` (the full uuid hex if that key is
  taken), never the bare crate name: cargo lets a config-file `[patch]`
  item — the project's, an ancestor directory's, or `$CARGO_HOME`'s —
  replace the manifest item with the same key whatever its version, so a
  crate-named key could be silently shadowed by your own config. Keys any
  of those config files already use are avoided. Every lookup (re-run,
  revert, VEX discovery) is key-agnostic: an entry belongs to
  `name@version` when its crate (`package`, else the key) is `name` and its
  path is `.socket/vendor/cargo/<uuid>/<name>-<version>`. The key is a
  function of the patch uuid, so the order two versions' keys sort in is
  arbitrary — which is why cargo below 1.45 cannot be relied on for a
  multi-version project (above).
- **Your entries.** User-authored `[patch.crates-io]` entries are never
  modified. One — in `Cargo.toml` or any cargo config file cargo merges
  (project, ancestors, `$CARGO_HOME`) — that patches the same crate and is
  not provably another version (a git/registry patch, or a path whose
  `Cargo.toml` version is unreadable or equal) refuses the vendor with
  `user_authored_patch_entry`.
- **Refusals.** `cargo_manifest_not_workspace_root`: run from a workspace
  member (cargo ignores `[patch]` outside the workspace-root manifest) —
  run from the root. `cargo_manifest_patch_source_alias`: the manifest also
  has a `[patch."https://github.com/rust-lang/crates.io-index"]` table,
  which cargo lets replace `[patch.crates-io]` wholesale — move its entries
  under `[patch.crates-io]`. Also `cargo_manifest_unreadable`,
  `cargo_manifest_unparseable`, and `redirect_symlinked_file_unsupported` for a
  symlinked `Cargo.toml` (the one symlink code every mode uses).
- **Formatting.** Comments, ordering, CRLF / mixed line endings, a UTF-8
  BOM and the trailing-newline state are preserved; a revert with nothing
  else changed restores `Cargo.toml` byte for byte, and keeps your own
  `[patch]` / `[patch.crates-io]` headers (an explicit `[patch]`, or a
  `[patch.crates-io]` that another table follows or that carries a
  comment).
- **Migration.** Projects vendored by an older release carry the entry in
  `.cargo/config.toml` (or `.cargo/config`). Re-running `vendor`,
  `scan`/`get --mode vendored`, or `repair` moves it into `Cargo.toml`
  (`cargo_wiring_migrated`), updates the vendor ledger, and deletes a config
  file (and `.cargo/`) the move emptied; a legacy entry that cannot be
  removed fails the run with nothing changed (`cargo_legacy_wiring_kept`).
  A project hit by the old multi-version overwrite (a second vendored
  version repointed the crate-named config key, leaving the first
  version's lock entry detached and unwired) is healed the same way
  (`cargo_wiring_restored`). The same re-run or `repair` also tags an
  untagged copy and lock entry (`cargo_version_tagged`). Every revert
  removes both spellings.

## Cargo: what `vex` attests from the lock

`vex` attests a hosted or vendored crate only from files cargo acts on.

- **A hosted lock entry needs a declaration that routes it.** Cargo resolves a
  dependency from the source its declaration names. A `Cargo.lock` entry sourced
  from a Socket patch registry therefore counts only while a declaration cargo
  honors sends that version there: a dependency in the root `Cargo.toml` or a
  workspace member's with `registry = "socket-patch-<uuid>"` and a requirement
  that accepts the locked version (what hosted scan writes), or a hand-written
  `[patch.<source>]` entry with that registry in the root manifest or the project
  cargo config. Without one, cargo takes the crate from crates.io and rewrites the
  lock, or fails under `--locked`. So `vex` attests nothing for a crate that only
  registry dependents declare, for a registry named only on a `[patch]` entry
  cargo ignores (a `[patch."https://github.com/rust-lang/crates.io-index"]` table
  replaces `[patch.crates-io]`) or on a `[workspace.dependencies]` entry nothing
  inherits, or for a lock with no readable `Cargo.toml` beside it. The run warns
  `patched_ref_unattributable` and names the lock entry; `rollback` and `remove`
  still restore it.
- **Run it from the workspace root.** Cargo ignores `[patch]` in a workspace
  member and reads `Cargo.lock` only at the workspace root. Run from a member (a
  directory an ancestor `[workspace]` does not `exclude`, or a package with
  `package.workspace`), `vex` reads no cargo wiring: a `[patch]` path entry, a
  registry pin and a `Cargo.lock` left beside the member attest nothing. Each
  member file that names a Socket patch gets a `patched_ref_unattributable`
  warning that names the workspace root; `rollback` and `remove` still unwind a
  hosted pin left there. Hosted scan and `vendor` refuse the same directories
  (`cargo_manifest_not_workspace_root`).

## Bazel workspaces: the build file in a vendored crate

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

A rules_rust crate hub (`crate.from_cargo`) builds a vendored crate from its copy under
`.socket/vendor/cargo`: the build after `scan --mode vendored` is the patched one, with no
repin. From rules_rust 0.59.0 on, the hub's tool, cargo-bazel, also writes a `BUILD.bazel`
into the copy's own directory each time Bazel evaluates the hub, as it does for every crate
a Cargo workspace takes from a path. The scan recorded no such file, and Bazel reads it as
a package of your workspace.

socket-patch does two things about that file, both only where the Bazel workspace has a hub
of the project's crates: `MODULE.bazel` at the Bazel root (see
[`.bazelignore`](#bazel-workspaces-bazelignore) for where that is, and for the checkouts in
which no root is looked for), or a file it includes, calls `from_cargo` on the extension
`crate` of `@rules_rust//crate_universe:extensions.bzl` (or of `extension.bzl`, its older
name), and that call

- is a statement of its own: one in a comprehension, behind an `and` or in a condition may
  never run, and is passed over;
- names the project's `Cargo.lock` as its `cargo_lockfile`, or the project's root
  `Cargo.toml` among its `manifests`, by a label of your own repository that is written
  out as a string (`"//:Cargo.lock"`, `"//services/api:Cargo.toml"`).

A hub that names the files of another Cargo workspace of the checkout, or names its files
through a constant, is not taken for a hub of this project: socket-patch then does neither
of the two things, and what follows a build is what is described under "Limits".

**Bazel is kept out of the copies.** While the project has vendored crates, the
`.bazelignore` at the Bazel root holds the line `.socket/vendor/cargo` (after the project's
path from that root, for a project below it), under the comment line
`# socket-patch: patched crate copies, not Bazel packages (to opt out, comment out the next line)`.
`scan --mode vendored` writes the two lines and `vendor --revert` takes them away; every
rule of the Go lines in [Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)
holds for them: which commands bring the file in line, what covers a directory, the opt-out,
the warning `bazelignore_not_updated`. A command whose `--ecosystems` leaves `cargo` out
adds no line. What the line is for, measured with rules_rust 0.75.0 on Bazel 9.3.2 and 8.8.2
(with rules_rust 0.56.0, on 7.7.2, a build writes no file):

- The hub does not build the crate from the file in the checkout. It reads the copy by its
  path, copies the directory into a repository of its own and renders the build file there
  again. So the build with the line is the same patched one, and another file under the
  same banner does not change what the crate is built from.
- Without the line the file makes the copy a package of your workspace: `bazel query //...`
  lists its targets, and `bazel build //...` builds those not tagged `manual` (cargo-bazel
  tags the crate's library so). That package names repositories only the hub sees, so for a
  vendored crate with a dependency the commands that analyse every target fail on it:
  `bazel cquery //...` and `bazel query 'deps(//...)'` end with `No repository visible as
  '@crates__<dependency>' from main repository`, or with the same words about `@platforms`,
  which the file names too: Bazel reports the first of the two that it meets. With the line
  both pass, and `//...` holds your own targets alone.

**Under that line, the file is no change of the copy.** `vendor --check` passes, `vex`
attests the crate, `repair` has nothing to restore, and a second `scan --mode vendored`
reports the copy `already_vendored` and downloads nothing. socket-patch never writes the
file, and removes it only with the copy: on `vendor --revert`, or when it replaces a copy
that is changed in another way. Only this file is left out of the comparison with the
ledger's inventory:

- a regular file named `BUILD.bazel` in the copy's own directory that the inventory does
  not list (a build file the crate ships is listed, and is held to the crate's bytes);
- that starts with the banner of every file cargo-bazel renders: a line of `#`, the line
  `# @generated`, and a line that starts with `# DO NOT MODIFY: This file is auto-generated
  by a crate_universe tool.`;
- in a project whose Bazel workspace has a hub of its crates, as above;
- in a copy that a line of the root's `.bazelignore` covers: the line socket-patch writes,
  or one of your own for the directory or one above it (`.socket`).

In any other case a file like it is a changed copy, as before (`vendor_inventory_mismatch`).
Every recorded file is still held to its bytes, any other file the scan did not record is
still a changed copy, and a download that `repair` or a scan stages for a copy is held to
the inventory alone. Of the build file itself socket-patch reads the banner and nothing
after it: the rest differs from one machine and one ruleset release to the next, so no
recorded copy of it could be compared. That is why the line is part of the rule: a
`BUILD.bazel` that someone else puts into a copy under the same banner is let through only
where Bazel reads no package there, and where Bazel does read it, it is a changed copy.

Limits:

- With the path line commented out (the opt-out), or where the line could not be written
  (`bazelignore_not_updated`), or in a checkout vendored by an earlier release until a
  command that writes the line has run (`scan --mode vendored`, `repair`, `apply`), the copy
  is a package again and cargo-bazel's file is a changed copy again: after the next build
  those two commands fail, `vendor --check` exits 1, `vex` leaves the patch out, and the
  next vendored scan downloads the crate again.
- Both parts need the Bazel root, which is looked for as the `.bazelignore` section says:
  above the project's own directory only up to the root of its git checkout, and only when
  that checkout's `.git` belongs to you, to root, or to the user `sudo` ran for. A project
  that is a checkout of its own below the root (a submodule), or a checkout that a CI
  container mounts from another user, has no Bazel root for socket-patch: both parts are
  off there, and the commands above fail after a build although they pass on a developer's
  machine.
- A workspace whose module files make no hub of the project's crates gets neither: no line
  is written, and a `BUILD.bazel` in a copy is a changed copy. That holds for a hub of the
  older `WORKSPACE` system (`crates_repository`) and for rules_rust's `crates_vendor`. By
  rules_rust's source, which no build here has run, `crates_vendor` with `mode = "local"`
  renders build files into the checkout that name a path crate by its package: there the
  file in the copy is what Bazel builds the crate from, and a `.bazelignore` line would take
  the crate out of the build. A workspace that has both such a vendor target and a hub over
  the same Cargo workspace must comment the line out.
- Bazel leaves an ignored directory out of every `glob()` of a package above it. A target
  that hands the project's files to a `cargo` of its own through such a glob no longer
  receives the copies. From rules_rust 0.59.0 on, the build file that cargo-bazel writes
  into a copy takes that copy out of the glob in the same way.
- Not covered: a crate that ships a `BUILD.bazel` of its own. By its source, which no build
  here has run for such a crate, cargo-bazel writes its file over that one. The inventory
  lists the crate's, so the copy reads as changed after a build, as it did before, until a
  second `scan --mode vendored` or `repair` restores the crate's file.

## Go: directory replaces and go.sum

Both Go modes work through a `go.mod` `replace` directive pointing at a committed
directory — `.socket/go-patches/<module>@<version>/` in agent mode,
`.socket/vendor/golang/<uuid>/<module>@<version>/` in vendored mode — because the module
cache is `go.sum`-verified, so patching it in place can't build. Go **never verifies a
directory `replace` target against `go.sum`** — that is by design (it's how local module
development works), and it means the committed patched tree itself is the protection:
commit it, and review it like any other vendored code. The wiring survives
`go mod tidy`, and `apply --check` gives CI a read-only audit that the committed
redirects still match the manifest.

Reinstalling the same module version (`go clean -modcache`, `go mod download`,
`go get module@version`, and `go mod tidy`) preserves the local replacement.
Agent reapplication can reuse the committed copy after cache removal, but only
after verifying its patch hashes and replacement wiring. Changing the required
module version needs a matching patch for that version; the old version-pinned
replacement does not patch a different release.

Local modes keep the replaced module's original checksum lines in
`.upstream-go.sum` beside the patched module tree. Commit that file with `.socket/`:
rollback restores those lines offline even after `go mod tidy` removes them from
`go.sum`. A conflicting checksum fails rollback without removing the replacement.
Projects patched by older releases without this backup may still need
`go mod download <module>@<version>` after rollback.

When native Go vendoring is active, VEX and the audit commands also verify
`vendor/`, including the workspace vendor tree. A pristine or modified runtime
file there fails verification even when the `.socket` copy remains intact.
Regenerate it with `go mod vendor` or `go work vendor`.

Hosted mode uses a fork-style module replacement and two committed checksums:

```text
# go.mod
replace example.com/module v1.4.2 => patch.socket.dev/gopatch/<uuid> v1.4.2-socketpatch.1

# go.sum
patch.socket.dev/gopatch/<uuid> v1.4.2-socketpatch.1 h1:<module-zip-hash>
patch.socket.dev/gopatch/<uuid> v1.4.2-socketpatch.1/go.mod h1:<module-file-hash>
```

The service supplies the replacement path, version, and both hashes; the example
version is illustrative. Both hashes must be present before the CLI writes the
replacement. Go uses committed `go.sum` entries without consulting the checksum
database for those entries, so a fresh checkout needs no per-machine checksum
exemption. A mismatched checksum still fails the build. The rewriter removes the
replaced version's original sum lines to keep the result stable under `go mod tidy`.
When no package of the patched module is imported, `go mod tidy` drops the zip-hash
line and the build still works; re-running `scan --mode hosted` writes it back, so a
later import of the module builds without a `missing go.sum entry` error.
In a `go.work` workspace `vex` does not attest a pin with only the `/go.mod` line:
go builds a workspace without keeping each member's `go.mod` complete, so a member's
dependency can select a newer version of the module that no committed file shows.
`vex` then needs the patched module in the module cache to attest it.
A re-pin to a newer patch (a superseding patch uuid, or the same patch republished
at a new `-socketpatch.<n>` version) also removes the previous Socket module's sum
lines, so `go mod tidy -diff` stays clean after a patch update.

This requires a free, publicly retrievable patch reference carrying a `goproxy`
override. CLI support does not imply a patch is published for a particular module.

### Global mode: tools built with `go install`

With `--global` / `--global-prefix` there is no project to redirect, so `apply`
patches the module cache copy (`$GOMODCACHE/<module>@<version>/`) in place. That
changes what the next build compiles, and nothing else: a tool installed earlier
with `go install pkg@version` is a static binary that keeps running the unpatched
code. After a global apply, socket-patch reads the build info of the binaries in
`$GOBIN` (else `bin/` of each `GOPATH` entry, default `~/go/bin`, plus
`<root>/bin` for a cache at `<root>/pkg/mod`) with `go version -m`, and warns
`go_installed_tool_stale` for each one built from a patched module before it was
patched, with the command that rebuilds it:

```sh
go install example.com/tool@v1.0.0   # rebuilds from the patched cache
```

`vex -g` omits the patch with the same code while such a tool remains. A binary
copied out of those directories can't be found; rebuild it the same way. While
the cache copy stays patched, `go mod verify` reports `dir has been modified`
for it until `rollback -g`.

### Files go derives from go.mod

Two files the go command derives from `go.mod` can disagree with a new or removed
socket `replace`, and go then refuses to build. socket-patch does not regenerate
them (that needs the go toolchain and the whole module graph); `apply`, `vendor`
(including `vendor --revert`), `rollback`, `remove` and `scan --mode hosted` warn
with the command that does, and
`apply --check` / `vendor --check` report the disagreement as drift until it is run:

| Warning code | When | Fix |
| --- | --- | --- |
| `go_vendor_modules_txt_out_of_sync` | A committed `vendor/` directory (`go mod vendor`; `go work vendor` for a workspace) whose `vendor/modules.txt` does not record a socket `replace`, or still records one that was removed. go builds with `-mod=vendor` and fails with "inconsistent vendoring" | `go mod vendor` (or `go work vendor`), then commit `vendor/` |
| `go_requirements_out_of_sync` | The patched module's own `go.mod` requires a dependency at a version above the one the project's `go.mod` lists (agent and vendored modes; `apply` also reports a requirement the patch added). The default `-mod=readonly` build fails with "updates to go.mod needed" or "missing go.sum entry" | `go mod tidy`, then commit `go.mod` and `go.sum` |

### Bazel workspaces: `.bazelignore`

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

In a Bazel workspace the module copies of vendored and agent mode are directories that Bazel
and gazelle walk like any other. A BUILD file in a copy (one the module ships, or the one
`bazel run //:gazelle` writes there) is then a package of the workspace, gazelle's `go_deps`
copies the directory with that file, and every target that uses the module fails to load
(`No repository visible as '@rules_go'`). So socket-patch keeps the copies out of the
workspace's packages with `.bazelignore`. Agent mode is
[not supported for Bazel builds](#bazel-workspaces-what-is-supported); its copies get the
line all the same, so that they cannot break the workspace.

A project is in a Bazel workspace when its directory, or one above it up to the root of its git
checkout, holds a regular file `MODULE.bazel`, `REPO.bazel`, `WORKSPACE` or `WORKSPACE.bazel`
(the names Bazel itself looks for); the nearest such directory is the Bazel root. On a disk
that folds case a regular file named `workspace` or `Module.bazel` counts too, as it does for
Bazel itself;
[`SOCKET_NO_BAZEL=1`](#bazel-workspaces-a-project-that-bazel-does-not-build) is the way out
for a checkout where such a file is no workspace. No project is in a Bazel workspace for a
run with that variable, which adds no line and still takes away the pair of a copy that is
gone. The checkout
is the one the `socket.yml` lookup takes for the repository root: on Unix its `.git` belongs to
you, to root, or to the user `sudo` ran for (a root process takes any owner's). A project in no
such checkout is looked for in its own directory only: nothing above it is read or written. In
a Bazel workspace, every command that can write or remove a copy (`scan`, `get`, `apply`,
`vendor`, `vendor --revert`, `rollback`, `remove`, `repair`) ends by bringing the root's
`.bazelignore` in line with the copies on disk, unless it is a dry run. A command whose
`--ecosystems` leaves `golang` out adds no line; it still takes away the pair of a copy that is
gone:

- While `<project>/.socket/vendor/golang` (vendored mode) or `<project>/.socket/go-patches`
  (agent mode) exists, the file names that directory by its path from the Bazel root, on a line
  of its own under the comment line
  `# socket-patch: patched Go module copies, not Bazel packages (to opt out, comment out the next line)`.
  The two lines are added at the end of the file, in its line breaks, and the file is created
  when it is missing. Nothing is added when a line already covers the directory: its path or a
  directory above it. Bazel reads a line literally, so a pattern, or a line with a space before
  or after it, covers nothing.
- Once the directory is gone, the pair is removed, and the file is the one of before, byte for
  byte: a last line that had no line break has none again. A file that is left empty is
  deleted, also when it was an empty file of yours. socket-patch knows its pair by the start
  of the comment line, `# socket-patch:`: a path line under a line that starts so is its own,
  whatever the rest of that line says, and a line without one above it is never changed. Only a
  directory that is not there is gone: one that cannot be looked at (a directory above it that
  you may not search) keeps its pair, and gets none. `rollback --preserve-state` keeps a
  vendored copy on disk, and with it the line.
- To keep the copies visible to Bazel (see the first limit below), comment the path line out
  and leave the comment line above it: `# .socket/vendor/golang`. socket-patch then adds no
  line for that directory, gives no warning about it, and never touches the two lines again.
  The commented path may end in one `/` or start with `./`. Deleting both lines is no opt-out:
  the next command writes them back. Neither is commenting out both lines, or a path line
  changed in any other way (a space after it, a second `#`, a blank line above it).

Commit `.bazelignore` with `go.mod` and the copy. A command that changed the file says so
(`Updated <path>` or `Removed <path>`, on stdout, not under `--json` or `--silent`). With a
`--manifest-path` into another project, the agent copies are those of `--cwd` and the vendored
ones those of the manifest's project, and the command brings the file of each project's Bazel
root in line. Bazel 8 and 9 also take `ignore_directories` in `REPO.bazel`, which socket-patch
does not read: a workspace that ignores `.socket` there gets the line as well, and both
together are fine.

When the file cannot be written (a symbolic link or a directory in its place, a read-only
directory, a read-only file, which is neither replaced nor deleted), the command still succeeds
and warns `bazelignore_not_updated` with the line to add, or, for a copy that is gone, that its
two lines can be deleted.

The same commands keep one more pair by the same rules, for Maven: while
`<project>/.socket/vendor/maven` exists, which holds the jars vendored mode commits for a
rules_jvm_external hub ([Bazel workspaces: Maven](#bazel-workspaces-maven)), the file names it
under the comment line
`# socket-patch: patched Maven jars for a Bazel hub, not Bazel packages (to opt out, comment out the next line)`.
A command whose `--ecosystems` leaves `maven` out adds no such line. The opt-out, the removal
and the warning are as above; a command that changed the file for it says `Updated <path>` or
`Removed <path>` with what the line is for.

Side effects and limits:

- Bazel leaves an ignored directory out of every `glob()` of a package above it as well. A
  target that hands the project's Go files to a `go` command of its own through such a glob (a
  `genrule` that runs `go build`, a source archive, an image layer) no longer receives the
  copies, and its `go build` fails in the sandbox:
  `replacement directory ./.socket/vendor/golang/... does not exist` (Bazel 9.3.2). Without the
  line the same target builds until the first `bazel run //:gazelle`, whose BUILD file in the
  copy takes the copy out of the glob in the same way. With the line it builds when it names
  the files of the copy one by one beside the glob, or runs outside the sandbox. Such a
  workspace can opt out as above.
- Only Go module copies are covered, and the vendored crates of a workspace with a
  rules_rust crate hub, which have a comment line of their own (see
  [Bazel workspaces: the build file in a vendored crate](#bazel-workspaces-the-build-file-in-a-vendored-crate)).
  The unpacked packages other ecosystems keep under `.socket/vendor/` get no line.
- A Bazel root that socket-patch does not look for gets no line, and no warning is given: add
  the line by hand, with the directory's path from that root. That is a root above the root of
  the project's git checkout (the project is a git submodule, or several checkouts sit below
  one Bazel workspace), and a root above a project that is in no git checkout (a Docker build
  context, an unpacked source archive) or in a checkout of another user. Nothing outside the
  checkout, or above such a project, is read.
- The Bazel root is the nearest directory with a workspace file. When that workspace is nested
  in a larger one (`outer/MODULE.bazel`, `outer/inner/MODULE.bazel`, the project in `inner`),
  the line is in `inner/.bazelignore`, which only a Bazel or gazelle run from `inner` reads. A
  run from `outer` takes `inner` for part of its own tree (Bazel 9.3.2, gazelle 0.54.0):
  `bazel build //...` loads the packages under `inner`, a BUILD file in the copy among them,
  and `bazel run //:gazelle` writes a `BUILD.bazel` into the copy, after which the build in
  `inner` fails as above. Unless `outer/.bazelignore` already names `inner`, add the line there
  with the path from the outer root: `inner/.socket/vendor/golang`.
- A project patched by an earlier socket-patch gets its line from the next `scan` or `get`
  that patches in the project's mode, `repair`, `rollback`, `remove` or `vendor --revert`, and
  from `apply` or `vendor` where the project has a manifest (a project that is only vendored
  has none, and both end before this step). A `scan` that writes nothing else (hosted mode with
  nothing to pin, `patches.enabled: false` in `socket.yml`) does not write this file either,
  and `list`, `vex` and the `--check` audits never do. So the first such command after an
  upgrade changes `.bazelignore` in a workspace that already has a copy: commit it. The line
  does not undo what gazelle wrote before: a gazelle run may have left a `BUILD.bazel` inside
  the copy, and the build stays broken until that file is gone. In vendored mode the next
  `scan --mode vendored` rebuilds the copy; in agent mode delete the `BUILD.bazel` files under
  `.socket/go-patches` by hand.
- `scan --prune` removes vendored copies the project no longer uses after the scan's own step
  has brought the file in line, and then takes away the pair of a copy it removed. A warning
  the scan gave for that copy before is then out of date, and a file that pass cannot write is
  reported by the next command.
- Two projects under one Bazel root share the file. Each command edits it under an advisory
  lock on the root directory itself (no lock file is made anywhere, and a command with nothing
  to change takes no lock), so commands that run at the same moment each keep their lines.
  Without the lock (on Windows, where a directory cannot be locked this way; on a file system
  without such locks; when the lock stays held for a second) a pair that one project adds while
  another project's pair is removed can be lost until the next command in that project. Pairs
  that are only added are safe without it: each is one write at the end of the file. A command
  that fails after it removed a copy can leave the pair of that copy behind, which ignores
  nothing; the next command removes it.
- A project directory whose path from the Bazel root starts with `#` or white space, or holds
  `*`, `?` or `[`, cannot be named in `.bazelignore`: the line is written, and Bazel or gazelle
  does not honour it.

### Go workspaces (go.work)

Every Go path (`apply`, `vendor`, `scan --mode hosted`, `vex`, `list`,
`rollback`) reads the workspace the way go does. The `go.work` in effect is
`GOWORK` when it names an absolute file, none under `GOWORK=off`, and
otherwise (`GOWORK` unset, empty or `auto`) the nearest `go.work` at or
above the project. A relative `GOWORK` makes go fail
(`invalid GOWORK: not an absolute path`), so socket-patch writes nothing for
it and attests nothing. `vex` reads the same workspace, members outside the
project included: a Socket replace that workspace overrides, ignores or
rejects (the check the writers run before writing one), or one in the
project's own `go.work` while go builds another, stays listed, so `list`,
`rollback` and `remove` find it, but is not attested
(`go_workspace_override`).

`GOFLAGS` is read the same way (the environment, then the `go env -w`
file). A `-modfile` in it that names any file other than the project's
`go.mod` makes go build from that file and its `.sum` and ignore `go.mod`'s
replaces, and in workspace mode go refuses `-modfile` outright. socket-patch
then writes no replace, `apply --check` and `vendor --check` fail on one
already written, and `vex` attests none of the project's Go patches. A
relative `-modfile` is taken from the project directory, where go is
assumed to run. Unset it (`go env -u GOFLAGS` if `go env -w` set it) and
re-run.

In workspace mode go reads `replace` directives from `go.work` and from the
`go.mod` of each module it `use`s. Run in the directory holding `go.work`,
`apply`, `vendor` and `scan --mode hosted` write the `replace` of a module
the workspace shares into `go.work`, as `go work edit -replace` would: when
that directory has no `go.mod` of its own (the usual layout), when another
`use` member lists the module (requires it, or for a go < 1.17 member has its
zip line in `go.sum`), or when `go.work` already holds a Socket replace of it.
The last two need `go.work` to `use` that directory's own module: for one it
doesn't use, a `go.work` replace would patch the members and never the
module, so the `go.mod` replace is refused (below). A replace onto a
`.socket/` copy that `go.mod` holds from before another member listed the
module moves into `go.work` the next time `apply` or `vendor` writes it (a
`vendor` takeover then deletes the `.socket/go-patches/` copy no file names
any more); a hosted pin there stays, its sum lines beside it, and in
workspace mode the `go.work` replace overrides it.
Only the directory's own `go.work` counts: when `GOWORK` names another file
in it (say `ci.work`), go doesn't read `go.work`, so socket-patch never
writes the replace there. It treats that file like a workspace file in
another directory: a module it `use`s takes the replace in its own `go.mod`,
and a directory with no module is refused ("has nowhere to go").
One `go.work` replace applies to every member. Member replaces of one
project-local copy would not: go resolves each against its own member
directory, sees two targets and refuses the workspace. The target is
relative to the `go.work` directory, where the copy lives
(`./.socket/go-patches/…` for `apply`, `./.socket/vendor/golang/<uuid>/…` for
`vendor`). A hosted pin is version-specific (`replace M v =>
patch.socket.dev/gopatch/<uuid> <sver>`) and its two sum lines go into
`go.work.sum`; the members' `go.mod` and `go.sum` are left as they are, so
their upstream sum lines stay for a `GOWORK=off` build. A `go.work` replace
does nothing for a build that doesn't read that `go.work` (`GOWORK=off`, or a
member copied out of the workspace): such a build links the upstream module,
and `vex` under `GOWORK=off` doesn't attest it.

Before writing a `go.work` replace socket-patch refuses one that would not do
what it says: `go.work` already replaces that version of the module (or every
version) with something else, or a member's own `replace` of it would be
overridden for every member. Run elsewhere, socket-patch writes its `replace`
into the module's own `go.mod` and first checks how the workspace treats it
(Go 1.26 precedence). A member `go.mod` replace does nothing, or breaks the
build, when:

- `go.work` replaces the same version of the module, or every version
  (`replace M => …`). go reads that replace before any member's, so the build
  links the go.work target. A go.work replace of *another* version does not
  override the member's replace of this one;
- `go.work` doesn't `use` the project, so workspace builds ignore its `go.mod`;
- another `use` member already replaces the same `module@version` with a
  different target, so go refuses the workspace ("conflicting replacements").
  A hosted replace names the same Socket module in every member and doesn't
  conflict. Run socket-patch in the directory holding `go.work` instead,
  which replaces the module once there;
- another `use` member replaces every version of the module
  (`replace M => …`) with a different target. Depending on the `use` order,
  go then links that target or refuses the workspace.

`apply`, `vendor` and `scan --mode hosted` refuse to write such a replace and
say which case applies (hosted: `redirect_golang_workspace_conflict`, nothing
written and the patch not reported redirected). A replace written before the
`go.work` changed is reported as `go_workspace_replace_ineffective` by
`apply`, `vendor` and `scan --mode hosted`, fails `apply --check` and
`vendor --check`, and `vex` leaves the patch out (`go_workspace_override`).

The build list of a workspace is the union of every `use` member's
requirements, so another member can require a higher version of the patched
module and make a replace pinned to the lower one inert. go doesn't keep
member `go.mod` files tidy in workspace mode, so a member's dependency can
raise the module too, with no member's `require` showing it. socket-patch
works out which version the workspace selects the way go does: minimal
version selection over each member's `require`s and the `go.mod` of every
dependency go loads, read from the dependency's replacement directory or the
module cache (`$GOMODCACHE/cache/download`). `go.sum` and `go.work.sum` are
not evidence: go only ever appends to `go.work.sum`, so it keeps the line of
a version nothing requires any more. When a `go.mod` it needs is missing
(a fresh clone before `go mod download`, or a member's `go.mod` it can't
read) and nothing it did read already shows a higher version, the answer is
unknown: `apply` still writes the replace, but `apply --check` fails, `vex`
leaves the patch out (`go_version_not_selected`) and hosted mode writes
nothing (`redirect_golang_not_in_module_graph`) until `go mod download` puts
the files in the module cache. For the same reason `vex` never attests a
hosted pin in a workspace from its `/go.mod` go.sum line alone; it needs the
Socket module's zip line.

A module that is itself a `use` member (a local checkout of a dependency,
`use ./dep`) is built from that directory and go ignores every `replace` of
it. `apply`, `vendor` and `scan --mode hosted` refuse to replace it and say
so; patch the checkout itself instead.

Every mode records and discovers what it wrote in `go.work`: `apply --check`,
`vendor --check`, `list` and `vex` read the `go.work` replaces (`vex` with
source `go.work`, hosted pins checked against `go.work.sum`), `remove` and
`vendor --revert` drop the replace from `go.work` byte for byte (the vendored
ledger records the wiring file as `go.work`), and `rollback` of a hosted pin
removes the `go.work` replace and the Socket lines of `go.work.sum`, deletes a
`go.work.sum` those lines leave empty (hosted mode keeps no record of whether
the file existed before the pin; go never writes an empty one, so only a
`go.work.sum` you created empty yourself is lost), and puts the upstream pair back only
where no sum file still holds it (a member's `go.mod` pin rolled back with it
gets the pair back in that member's `go.sum`, as every `go.mod` pin does). A committed workspace `vendor/` directory
needs `go work vendor` after any of these
(`go_vendor_modules_txt_out_of_sync`). Discovery also reads each in-root
member's `go.mod` at a `go.work` root without one of its own (pins an older
release wrote there), and `rollback` removes those too.

A `replace` names an exact module version, so it only works while the build
selects that version. socket-patch reads which version that is from `go.mod`
and `go.sum` (every workspace member's in workspace mode): the `require` line in a go 1.17+ module, or, in an older module
(whose `require` lists only lower bounds and leaves out transitive modules),
the highest of the required version and the versions `go.sum` has a module
zip line for. `apply` and `scan --mode hosted` refuse to write a replace for
any other version. In a workspace the build takes the highest version any
`use` member selects, so `apply`, `vendor`, `apply --check`, `vex` and
`scan --mode hosted` read every member's `go.mod` and `go.sum` too: a member
that requires a newer version makes a replace pinned to the older one inert.
A hosted rescan removes a pin it wrote once another member outranks it.
After an upgrade such as `go get M@v1.0.1`, `apply --check` fails and `vex`
leaves the patch out (`go_version_not_selected`) until you get a patch for the
new version.

A module the build uses only as the target of another module's replacement
(`replace other.com/fork => example.com/upstream v1.0.0`) is not patched
either. go downloads the target and records its `go.sum` lines under the
target's own path, but the build list holds only `other.com/fork`, and go
doesn't apply a replace to a replacement. So a zip line at the target's version
doesn't count: `apply`, `vendor` and `scan --mode hosted` refuse the patch
(hosted: `redirect_golang_not_in_module_graph`), and a replace written before
the fork replace appeared fails `apply --check` and is left out of `vex`
(`go_version_not_selected`).

Paid hosted Go references are unsupported: embedding credentials in module paths
would expose them to module proxies and change module identity. Use vendored mode
for those patches; the CLI reports `redirect_golang_unsupported` when the required
hosted reference is absent.

Important limits:

- A replacement targets an exact original module version. Updating the `require`
  can leave it unused; re-scan and regenerate VEX after dependency updates.
- An internal `GOPROXY` must be able to serve or forward the Socket module path.
  Comma-separated proxy fallbacks do not recover from every HTTP error.
- User-authored conflicting replacements are preserved and the patch is refused.
  Missing module metadata, untrusted Socket module paths, or missing integrity
  values are also refused before writing.
- Local directory replacements in agent and vendored mode are not checked against
  `go.sum`; commit and review those trees. Hosted replacements use the module
  checksum mechanism above.

The implemented hosted shape and fresh-checkout behavior are exercised by
[`e2e_golang_hosted_build.rs`](../crates/socket-patch-cli/tests/e2e_golang_hosted_build.rs).

## Bazel workspaces: Composer

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

No Bazel ruleset builds PHP or takes Composer packages, so a PHP project in a Bazel workspace
brings its packages into the build with a few lines of its own: a repository rule or a genrule
that runs `composer install` from the committed `composer.lock`, or a committed `vendor/` tree
that Bazel reads as source files. Hosted mode patches the first two when Bazel runs the rule
or the action again: Composer runs on the lock that socket-patch rewrote and fetches the
patched archive. For the third, see vendored mode with the flag below. Agent mode is not
supported in a Bazel workspace.

Vendored mode is declined there by default. It makes `composer.lock` name the patched copy by
a path relative to the directory Composer runs in
(`.socket/vendor/composer/<uuid>/<vendor>/<name>@<version>`). A rule or a build action runs
Composer in a directory of Bazel's that holds `composer.json` and `composer.lock` and nothing
else, so Composer fails with `Source path "..." is not found for package ...`, and the build
fails with it, after a command that exited 0 (Bazel 9.3.2, 8.8.2 and 7.7.2). What a workspace's
rules do with the lock cannot be read from its files: a rule may take the lock through a glob,
or live in another module, and a committed `vendor/` tree does not show that no rule runs
Composer somewhere else as well. So socket-patch does not try to.

A project is in a Bazel workspace by the lookup of
[Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore): its directory, or one above
it up to the root of its git checkout, holds `MODULE.bazel`, `REPO.bazel`, `WORKSPACE` or
`WORKSPACE.bazel`. There, every command that would vendor a Composer package reports the
package `failed` with `vendor_composer_bazel_workspace` and exits 1: `scan --mode vendored`,
`get --mode vendored` and `vendor`. It writes nothing and downloads no patch, and a
package that is pinned hosted stays pinned. With `--dry-run`, `scan` and `get` list the package
as one the run would refuse and exit 0; `vendor --dry-run` reports the refusal and exits 1, as
it does for any package it could not vendor. The message names the Bazel root and the mode
that writes no such path: `--mode hosted`.

Vendored mode goes on when you say so, with `--allow-vendored-in-bazel` or
`SOCKET_ALLOW_VENDORED_IN_BAZEL=1`. That is for a project where Composer only runs in the
project's directory, or where the build finds the copy all the same:

- A project that Bazel does not build: a Dockerfile runs `composer install` in it.
- A project that commits its `vendor/` tree, when no rule of the workspace installs from the
  lock as well. The build is the patched one after your next `composer install` in the
  project, which copies the package from `.socket/vendor`, as in a project without Bazel.
- A project whose rule brings the project's `.socket` directory to where it runs Composer.

socket-patch checks none of these. The switch is not Composer's alone: it lets vendored mode
write for any package it would decline because the project is in a Bazel workspace, where the
build may not find the vendored copy. PyPI and RubyGems have such a refusal too, for a project
whose lock a hub of the workspace reads: see
[Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode).
So has NuGet, for a package of a rules_csharp hub whose block cannot be shown to work
(`vendor_nuget_bazel_workspace`, see
[Bazel workspaces: NuGet](#vendored-mode-under-a-rules_csharp-hub)).

`vendor --revert` is never declined. Neither is a package of a project that uses vendored
mode already, by a release before this refusal or with the flag:

- any package, once `packages` of `composer.lock` names a copy under `.socket/vendor/composer`;
- a package of `packages-dev`, once `packages-dev` names one.

Every later run for such a package goes on without the flag: a newer patch, the first patch of
another package, and a `scan` or `get` with no `--mode`, which runs in vendored mode there.
This is safe by the rule above. Either no Bazel rule installs from that lock, and then
vendored mode works there as it did before the refusal existed; or one does, and its build
already fails on a path in a section it installs, which one more path there does not change.
The section matters because a rule may run `composer install --no-dev`, which reads `packages`
alone: while only `packages-dev` names a copy, such a build passes, and a package of
`packages` is declined until the run has the flag. `vendor --revert` takes every such path
out again, and the next vendored run is then declined like a first one.

Limits:

- A project in a Bazel workspace that Bazel does not build, and one that commits its `vendor/`
  tree, are declined like any other until their lock names a vendored copy as above, or the
  run has the flag or
  [`SOCKET_NO_BAZEL`](#bazel-workspaces-a-project-that-bazel-does-not-build).
- A Bazel root that the lookup does not reach is not seen, and vendored mode goes on there as
  before: one above the git checkout (a project that is a checkout of its own, such as a
  submodule, in a Bazel repository), one above a project that is in no checkout or whose
  checkout's `.git` belongs to another user, and the home directory itself for a project
  below it.
- Hosted mode, which the message names, changes `composer.lock` and nothing else. It patches
  the build when Bazel runs Composer on that lock again. A repository rule that links the lock
  with `rctx.symlink` is not run again on Bazel 8 and 9 until its repository is fetched again,
  and a workspace that takes the package without the lock (an `http_archive` of its archive)
  never reads it: there the hosted run exits 0 and the build stays the unpatched one.

[`e2e_bazel_build/composer.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/composer.rs)
runs these flows on a real Bazel.

## Bazel workspaces: PyPI and RubyGems vendored mode

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

Two rulesets hand a lock of the checkout to Bazel through one call, a hub: rules_python's
`pip.parse` reads requirements files, and rules_ruby's `ruby.bundle_fetch` reads a `Gemfile` and
its lock. Each fetches what the file names into repositories of Bazel's own and builds from
there. Vendored mode makes that file name the patched copy by a path under `.socket/vendor`,
and neither ruleset builds from such a file:

- **PyPI.** The package's line of `requirements.txt` becomes
  `./.socket/vendor/pypi/<uuid>/<wheel> --hash=sha256:...`. rules_python 2.5.0-rc4 makes the
  name of a repository from that path, and the build of everything the hub serves fails with
  `invalid user-provided repo name 'pip_311__/_socket/vendor/pypi/<uuid>/<wheel>'`.
- **RubyGems.** The gem's declaration in `Gemfile` gets a `path:` and its entry of
  `Gemfile.lock` moves into a `PATH` section. rules_ruby 1.0.0-rc2 copies the two files into a
  repository of Bazel's and runs `bundle install` there, which fails with
  `The path .../.socket/vendor/gem/<uuid>/<name>-<version> does not exist.`

Both were measured on Bazel 9.3.2, 8.8.2 and 7.7.2, after a `scan --mode vendored` that exited
0 and reported the package vendored. So vendored mode now declines such a package, where the
files of the workspace show that a hub reads the file it would rewrite. For a PyPI package it
first asks whether the checkout shows that another form works, in which the build takes the
committed wheel, and writes that one where it does:
[Bazel workspaces: PyPI vendored mode as a download cache](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache).
For a gem it writes another form there, which rules_ruby builds, and declines only where
that form is not known to build:
[Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode).
What follows is what happens everywhere else.

**What is read.** The project is in a Bazel workspace by the lookup of
[Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore). There socket-patch reads
`MODULE.bazel` and the files it includes, and the `WORKSPACE` file, as
[Bazel workspaces: VEX](#bazel-workspaces-vex) describes; nothing is evaluated and no Bazel is
run. A package is declined when one of these calls names, by a label written out as a string,
a file of the package's project that the vendored run for that package would point at a copy:

| Call | Attributes | Files of the project that count |
|---|---|---|
| rules_python `pip.parse` | `requirements_lock`, `requirements_by_platform`, `requirements_darwin`, `requirements_linux`, `requirements_windows`, `uv_lock` | `requirements.txt` and each file it includes with `-r` (in the project), as one set, where the run writes a requirements file; `uv.lock` in a uv project |
| rules_ruby `ruby.bundle_fetch` | `gemfile_lock`, `gemfile` | `Gemfile`, `Gemfile.lock` |
| any call of the `WORKSPACE` file that passes one of those attributes (`pip_parse`, `rb_bundle_fetch`) | the same; a label `@<name>//...` names the main repository where the file says `workspace(name = "<name>")` | the same |

The `WORKSPACE` file counts unless the checkout names a Bazel release of 9 or later, which
never reads one: a file that a move to Bzlmod left behind can still name the lock, and
stands in no build's way. The release is the one `.bazelversion` names, or
`USE_BAZEL_VERSION` in `.bazeliskrc`, and only three numbers name one (`9.3.2`). With an
older release, with `latest` or a release candidate, and with neither file, the
`WORKSPACE` file counts, because a Bazel 7 or 8 may build the checkout. Where it does not
count, it is no reason to decline and no doubt, whatever it holds.

Which files a run writes depends on the tool that locks the Python project, as in the matrix
at the top:

- A project with no tool lock is wired through its requirements files, and so is one
  whose only tool lock is a `poetry.lock` or `pdm.lock` that resolves no package. They count
  as one set: a package is declined when the hub reads any file of the set, also one that
  does not pin it, because that file can bring in the rewritten one with `-r`.
- A uv, Pipenv or PEP 751 lock is wired together with a pin of the same package in the
  requirements files beside it. So those files count for a package they name, and not for
  one they do not name.
- A Poetry or PDM lock is wired alone. A hub that reads the requirements file exported from
  it stands in no run's way, and the package is vendored as it is without Bazel. Bazel goes on
  building the registry's package from that file; `socket-patch vex` does not say so yet (see
  the limits of [Bazel workspaces: VEX](#bazel-workspaces-vex)). The one exception is a
  requirements file that holds the package by a URL, which is what a hosted pin is: a
  vendored run that takes the pin over restores that line, so the files count and the
  package is declined.

Every such call counts, also one that may not run (in a comprehension, behind an `and`). The
refusal is for every package whose run would write a file the call names, since the lock is
the project's, with one exception: a package that is already vendored (see below).

**What an uncertain reading does.** Where something of the workspace's files cannot be read
with certainty, and a call of the hub may be behind that, every package whose run would write
one of the files above is declined, in every project of the workspace, because the call may
read its lock. That is:

- a call of the hub whose file is not a plain string (a constant, a concatenation), or one
  that passes `*` or `**`;
- a hub proxy that is handed to anything but `use_repo` or `inject_repo`;
- a module file that is missing or cannot be read, or a statement of one that cannot be
  read, where the workspace calls the hub or a file that was read names its ruleset (a
  `bazel_dep` on rules_python or rules_ruby, or a `use_extension` of the hub's `.bzl` file);
- a root `MODULE.bazel` that cannot be read at all, or a `WORKSPACE` file that cannot be
  and counts (see above).

A file cannot be read here when one byte of it is not UTF-8 (a name in a comment is enough),
or when it is larger than 1 MiB; Bazel builds both. Going on there can leave a broken build
behind a command that exited 0; declining costs a vendored run, which the switch below brings
back. A workspace whose root `MODULE.bazel` and `WORKSPACE` file were read (or are not
there, or the `WORKSPACE` file does not count), and in which no file that was read calls
the hub or names its ruleset, is never declined for it, whatever else cannot be read.

**What you see.** Every command that would vendor the package reports it `failed` with
`vendor_pypi_bazel_hub` or `vendor_gem_bazel_hub` and exits 1: `scan --mode vendored`,
`get --mode vendored` and `vendor`. It writes nothing and downloads no patch, and a
package that is pinned hosted stays pinned (`vendor` reports `eject_refused`). With
`--dry-run`, `scan` and `get` list the package as one the run would refuse and exit 0;
`vendor --dry-run` reports the refusal and exits 1. The message names the call with its file
and line, the lock, and the mode to use instead:

```
`pip.parse` (MODULE.bazel:15) of the Bazel workspace at /repo names requirements.txt; vendored mode makes the lock name the patched copy by a path under .socket/vendor, and rules_python fails the build on such a lock; use `--mode hosted`, which names the patched package by a URL that rules_python fetches, or pass `--allow-vendored-in-bazel` if no build takes the packages of this project from rules_python
```

For an uncertain reading the message names the file, the line and the reason where the
call stands. For a PyPI package whose hub was read with certainty the message goes on with
why the download cache is not written
([the conditions](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache)). Hosted mode pins the patch in the same file, as a wheel URL with its sha256 or
as a gem source, and both rulesets build it: that is tested on the three Bazel releases, in
the checkout where vendored mode was declined. For a gem that holds for a
`ruby.bundle_fetch` without `gem_checksums`, as the message for a gem says. Where a
`gem_checksums` of the call holds the gem to another sha256, or is not written out in the
call, hosted mode writes nothing for the gem and its warning names the way on: see
[Bazel workspaces: RubyGems](#bazel-workspaces-rubygems).

**Where nothing changes.** A project in no Bazel workspace, a workspace that calls neither
hub, and a package whose run writes no file that a call names are vendored as before, with
the same output and the same files: a Python or Ruby project beside the one whose lock the
hub reads, a Poetry or PDM project whose exported requirements file the hub reads, or a
project that keeps a `requirements.txt` for pip while the hub reads a `requirements_lock.txt`
that socket-patch does not rewrite. In the last two cases Bazel goes on building the
unpatched package from its own file, as before.

Vendored mode goes on when you say so, with `--allow-vendored-in-bazel` or
`SOCKET_ALLOW_VENDORED_IN_BAZEL=1`: for a hub that no build of yours uses, for a `WORKSPACE`
file that your Bazel does not read while the checkout does not say so (Bazel 8 reads it
only with `--enable_workspace`; for Bazel 9, naming the release in `.bazelversion` is
enough, and no switch is needed), or for a `ruby.bundle_fetch` to which you add every file
of the vendored gem as `srcs`, which rules_ruby copies beside the Gemfile (no test here
builds that). socket-patch checks none of these. It is the switch of
[Bazel workspaces: Composer](#bazel-workspaces-composer). With it a gem is vendored by its
path, as in every other project, also where the form of the next section would be written
without it.

`vendor --revert` is never declined. Neither is a package that is already vendored: where
the file that the call names already names the copy of the same patch
(`.socket/vendor/pypi/<uuid>/`, `.socket/vendor/gem/<uuid>/`), a vendored run adds nothing to
what the hub reads. So a project that was vendored with the switch, or by an earlier release,
keeps passing its runs without the switch, a `scan` or `get` with no `--mode` included, which
runs in vendored mode there. A new patch for that package, or another package, is declined
until the run has the switch. Where the calls name more than one file of the project, each
of them that holds the package has to name the copy: a `uv.lock` that was locked again
beside a vendored requirements file does not, and the package is declined. Where the reading
is uncertain no file is known to be the hub's, so nothing is let through: every vendored run
there needs the switch.

Passing such a run does not mean that the build is the patched one. A build that takes the
project's packages from the hub fails on a vendored PyPI package, and on a vendored gem
unless the call lists the copy's files. For a PyPI package `vex` says of that state that the
package is `affected` ([Bazel workspaces: VEX](#bazel-workspaces-vex)); the way out is
`vendor --revert`, then `scan --mode hosted`.

Limits:

- Not seen, so vendored mode goes on as before and the build can break: a hub call in a
  `.bzl` file that a `WORKSPACE` file loads, a hub that another Bazel module declares,
  another tag or another ruleset that reads the same file under Bzlmod (rules_ruby's older
  `ruby.bundle`, rules_pycross, aspect_rules_py), a `WORKSPACE` call that hides its
  arguments behind `**`, the `pip_install(requirements = ...)` of an older rules_python in a
  `WORKSPACE` file, a Bazel root that the lookup does not reach, a `WORKSPACE` file of a
  checkout that names Bazel 9 or later while an older Bazel builds it (`USE_BAZEL_VERSION`
  in the environment outranks both files and is not read), and a hub whose call and whose
  `bazel_dep` are both in an included file that cannot be read, while the files that were
  read name neither.
- Declined although the build would pass: a `WORKSPACE` file that names the lock while the
  Bazel in use does not read that file and the checkout names no release of 9 or later, a
  hub call that never runs, and a workspace that does not use the ruleset while its root
  `MODULE.bazel` or its `WORKSPACE` file cannot be read here, or while a file that was read
  names the ruleset and another cannot be read.
- Declined although the run would write nothing to the file the call names: a package that
  is already vendored where the file that names its copy is not the one the call names (a
  requirements file that the named one includes with `-r`; the `Gemfile` when the call names
  the lock too and the lock does not name the copy), any already vendored package where the
  reading is uncertain, a package of a uv, Pipenv or PEP 751 project that the
  requirements file names in a form that is not wired with the lock (a range, extras), and a
  package of a project with no tool lock where the hub reads a file of the requirements set
  that neither pins the package nor brings in the file that does.
- Only the `Gemfile` spelling is looked for, as vendored mode wires no `gems.rb` project.
- A `pip.parse` that names a `uv.lock` is declined by the rule above, not by a measurement:
  no build was run on a vendored `uv.lock`.
- `repair` is not gated: it replaces a damaged copy of a package that is vendored already,
  and leaves the lock as it is.

[`e2e_bazel_build/pypi.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/pypi.rs) and
[`ruby.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/ruby.rs) run the refusal, the
switch and hosted mode on a real Bazel.

## Bazel workspaces: PyPI vendored mode as a download cache

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

Where a rules_python `pip.parse` hub reads the project's `requirements.txt`, the path line of
vendored mode breaks the build
([Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode)).
The line of hosted mode does not: the hub fetches a wheel that a requirement names by its URL
with Bazel's own downloader, by the sha256 of the line. And before Bazel downloads a file
that has a checksum, it looks in every `--distdir` for a file of that name and checksum. So
in such a project `scan --mode vendored` (and `get --mode vendored`, and `vendor`) writes
three things:

1. **The package's line of `requirements.txt`, exactly as hosted mode writes it**:
   `<name> @ <URL of the patched wheel on the patch host> --hash=sha256:<hex>`.
2. **The patched wheel**, downloaded once, at `.socket/vendor/pypi/<uuid>/<wheel>`, under the
   file name its URL ends in, with the files vendored mode keeps beside every wheel and its
   entry in `.socket/vendor/state.json`.
3. **One line in the `.bazelrc` at the Bazel root**, under a comment line of socket-patch's
   own:

   ```
   # socket-patch: the committed copy of a patched wheel, for Bazel's downloads (to opt out, comment out the next line)
   common --distdir=.socket/vendor/pypi/<uuid>
   ```

   The directory is written from the Bazel root (`svc/.socket/vendor/pypi/<uuid>` for a
   project in `svc`): Bazel reads a relative `--distdir` from the workspace root, from any
   directory a command runs in, and does not expand `%workspace%` in this option.

Commit all of it. The build then takes the committed wheel and asks no host. Measured with
rules_python 2.5.0-rc4 on Bazel 9.3.2, 8.8.2 and 7.7.2: a fresh clone builds the patched
package with the patch host stopped, a new output base and no copy of the wheel in Bazel's
repository cache, also from a sub-directory and beside a `--distdir` of your own.
[`e2e_bazel_build/pypi.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/pypi.rs) builds
that on the three releases, in a checkout whose `.bazelrc` has a `--distdir` line of its own.

Each patch gets a line for its own directory. A `--distdir` is one flat directory that Bazel
searches by file name, two patches of one release have wheels of one name, and the directory
of a patch is what vendored mode writes, checks and removes as a unit.

**When it is written.** Only where the files of the checkout show that it works. Each
condition that fails declines the package with `vendor_pypi_bazel_hub`, as before, and the
message ends with the one that failed:

- The project pins in `requirements.txt` alone (no uv, Pipenv, Poetry, PDM or PEP 751 lock
  holds the package), and that file is in pip's hash-checking mode: Bazel takes a committed
  file only for a download that has a checksum.
- The package's requirement is one exact pin with its hashes, which is what hosted mode
  rewrites; extras, an environment marker, an option, a comment or an indent on it decline,
  because the form was measured with the plain line.
- A `pip.parse` names that file by `requirements_lock`, and names no other file of the
  project by any attribute (a `requirements_linux` or `requirements_by_platform` beside it
  would build some platform from a file that is not written). Every call of the hub is
  written out and runs, nothing of the module files is in doubt, and no `WORKSPACE` file
  that counts defines repositories. One counts unless the checkout names a Bazel release of
  9 or later, which never reads it, as for
  [the refusal](#bazel-workspaces-pypi-and-rubygems-vendored-mode).
- Bazel selected rules_python 2.5.0 (or 2.5.0-rc4, the same commit). socket-patch reads that
  as it reads the release of rules_jvm_external: from the one `source.json` of the ruleset
  that `MODULE.bazel.lock` records, checked against what `MODULE.bazel` asks for. A checkout
  without that lock, or with a stale one, is declined: build once, so that Bazel writes it.
  Other releases fetch a wheel through other code, which no build here has run.
- The checkout names Bazel 7, 8 or 9 (`.bazeliskrc`, `.bazelversion`); or it names none and
  its `MODULE.bazel.lock` has a version that Bazel 7.5.0 to 9.3.2 write.
- No rc file of the checkout (`.bazelrc` and what it imports) names a downloader config
  (`--downloader_config`, `--experimental_downloader_config`), `--repository_disable_download`
  or a remote downloader, and all of them can be read. Bazel refuses a download that such a
  config blocks before it looks in a `--distdir`. An `import` or `try-import` of an absolute
  path declines as well: that file is outside the checkout, socket-patch does not read it,
  and it is where the settings of a site's mirror usually are.
- The line can be written: `.bazelrc` is no symbolic link and not read-only, and the
  project's path from the Bazel root holds no blank, quote, backslash or `#`.

Three more are seen only later. A requirement that names the package by a URL of the user's
own, and not by a version, is declined before anything is fetched (no scan finds a package in
such a line; `get` for the release does). A hub that names a file which brings
`requirements.txt` in with `-r` is declined, whichever of several hubs is written first. And
what the patch service serves must be a wheel for every platform (`-none-any.whl`): for a
source distribution or a wheel of one platform the run fails after its download
(`apply_failed`, with an error that starts `vendor_pypi_bazel_hub:`), writes no line and
keeps a wheel that an earlier run committed.

With `--allow-vendored-in-bazel` vendored mode writes the path line instead, here too: the
switch says that no build takes the project's packages from the hub.

**What it does not do.** The command says the first two in a warning
(`vendor_pypi_bazel_download_cache`) when it writes the form:

- pip outside Bazel reads the same line, and asks the patch host for the wheel. It does not
  take the committed copy.
- With the patch host unreachable, a changed or missing copy fails the build. With the host
  reachable, Bazel passes over such a copy without a message and downloads the pinned wheel:
  it never builds other bytes, and it never says that the committed copy is wrong.
  `socket-patch vendor --check` is what holds the committed wheel to the patch, so run it
  in CI. A machine whose repository cache already holds the wheel does not read the copy at
  all.
- A relock (`pip-compile`, a version bump) writes the registry's pin back over the line. The
  build is then green and unpatched, and the copy and its `.bazelrc` line stay behind
  without effect. `socket-patch vendor --check` fails on that, and the next scan pins the
  package again. That scan asks the patch service for the wheel once more, also where the
  committed copy is intact: the line holds the URL the service grants, and a run takes it
  from the grant.
- A downloader config that the files of the checkout do not show is not seen: one given on
  the command line, in the rc file of the home directory or of the machine, or in a file
  that a `try-import` names and this checkout does not have (a `user.bazelrc` that is not
  committed). Where it blocks the patch host the build fails although the copy is
  committed, as it fails on a hosted pin.
- A build that may not update Bazel's lock (`--lockfile_mode=error`) fails right after the
  command on Bazel 8.5 and later, until a build that may update `MODULE.bazel.lock` has
  run, as in hosted mode. Commit the updated lock with the patch.
- A Bazel command that reads no workspace rc file (`--ignore_all_rc_files`,
  `--noworkspace_rc`) does not see the line, and asks the patch host (by Bazel's
  documentation of the two options; not run).
- Not measured: a second Python version in the hub, Linux and Windows (every run was on
  macOS; CI runs the test on Linux), and remote execution.

**The `.bazelrc` lines.** They are kept as the `.bazelignore` lines of
[Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore) are, by the same commands
(every one that can write or remove a copy ends by bringing the file in line, unless it is a
dry run; one whose `--ecosystems` leaves `pypi` out adds no line). A line is added at the
end of the file for the directory of each such wheel while it exists, and the pair is taken
away once the directory is gone, which leaves the file as it was, byte for byte; a `.bazelrc`
left empty is removed, also when it was an empty file of yours. Your own lines are never
touched. To decline a line, put a `#` before it and leave socket-patch's comment above it:
nothing is added for that directory again, and the two lines stay yours. A `.bazelrc` that is
a link or read-only declines the package before anything is written (the conditions above).
A file that cannot be written when the command gets to it (it became read-only since, the
root directory takes no new file, or an undo finds its pair in a file it may not change) is
a warning, `bazelrc_not_updated`, that names the line to add or the pair that can be
deleted; without the line the build downloads the wheel from the patch host, as in hosted
mode.

**The other commands.** `list` shows the package as vendored, and `vex` attests it as a
vendored package whose committed wheel holds the patch (`not_affected`): the hub builds that
wheel, by the sha256 of the line. `vendor --check` verifies the committed wheel against the
patch and that `requirements.txt` still holds the line. `vendor --revert`, `rollback` and
`remove` put the pin back as it was, delete the directory and take the pair out of
`.bazelrc`; none of them needs a host. A later run in the same mode writes nothing, while
`requirements.txt` holds the line as the run wrote it. A line that has been changed since
(by hand: a comment after it, its hash moved to a line of its own) declines the package
with `vendor_pypi_bazel_hub` before anything is fetched, and the committed wheel and its
`.bazelrc` line stay: put the line back, or run `socket-patch vendor --revert` and vendor
again. A `scan --mode hosted` takes the package over: the line stays, and the copy and its
`.bazelrc` pair go. A newer patch of the package replaces the line, the wheel and the pair.

## Bazel workspaces: RubyGems vendored mode

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

For a gem whose `Gemfile` and lock a `ruby.bundle_fetch` call reads, vendored mode commits
the patched gem as the archive the patch service serves, and names it in the two files as
hosted mode names a patch registry, with a relative `file:` URL in the registry's place:

```
gem "rack", "~> 2.2", source: "file:.socket/vendor/gem/<uuid>/"     # Gemfile

GEM                                                                 # Gemfile.lock
  remote: file:.socket/vendor/gem/<uuid>/
  specs:
    rack (2.2.3)

DEPENDENCIES
  rack (~> 2.2)!

CHECKSUMS
  rack (2.2.3) sha256=<the patched gem>

.socket/vendor/gem/<uuid>/gems/rack-2.2.3.gem                       # the patched gem
```

rules_ruby asks Bazel for `<remote>gems/<name>-<version>.gem`. Bazel's server runs in the
root of the workspace and opens the relative URL from there, which Bazel documents nowhere,
and Bundler, in the `bundle install` step of the build, holds the file to the lock's
`CHECKSUMS` line. No file of Bazel's is written, and `MODULE.bazel.lock` stays as it is. The
directory of the patch also holds the marker of the patch and a `.gitignore` (`!*`) and
`.gitattributes` of its own: stock ignore templates name `*.gem`.

Built on Bazel 9.3.2, 8.8.2 and 7.7.2 with rules_ruby 1.0.0-rc2, and with Bundler 4.0.15
and 2.6.9 in the lock, which is the Bundler the hub installs and runs: the build is the
patched one on a machine that reaches no patch host, and one changed byte of the committed
gem fails the build of a machine that fetches the hub anew (`Bundler found mismatched
checksums`). By hand, and by no test here: a gem that the `Gemfile` does not declare builds
patched (9.3.2), and a build without the committed gem fails.

**Where it is written.** Only for a gem whose `Gemfile` or `Gemfile.lock` a call of the hub
names, read as
[Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode)
says, and only where each of these holds. All are read from the files of the checkout; no
Bazel is run. Where one does not hold the gem is declined with `vendor_gem_bazel_hub`,
nothing is written, and the message names it:

- **The checkout names a Bazel release that opens such a URL.** `.bazelversion`, or
  `USE_BAZEL_VERSION` in `.bazeliskrc`, names a release of Bazel 7, 8 or 9 other than 9.1.0.
  Bazel's own history says that the downloader of 9.1.0 fails on such a URL and that 9.1.1
  and 9.2.0 fixed it (read, not run). A checkout that names no release, or one that is not
  three numbers (`latest`, `8.x`), is declined: 9.1.0 may build it, or a release to come.
  What the environment of a machine names (`USE_BAZEL_VERSION` in a shell) is not seen.
- **No rc file of the checkout takes the download from Bazel's own downloader.** `.bazelrc`
  and the files it imports name none of `--experimental_remote_downloader` (a remote
  downloader is handed the URL in the place of Bazel's own), `--repository_disable_download`
  and `--vendor_dir` (a hub pinned in a vendor directory keeps the gems it has), however the
  option is set, and each of those files can be read. An rc file of the machine or of the
  home directory, and the command line, are not seen.
- **The project is the root of the Bazel workspace.** Bazel opens the URL from the root, and
  the committed gem lies under the project.
- **The workspace is read with certainty**: its module files are, no `WORKSPACE` file
  that counts defines a repository (one does not count where the checkout names a Bazel
  release of 9 or later, as in
  [Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode)),
  every `ruby.bundle_fetch` call writes out the files it reads, and a call that reads the
  `Gemfile` or the lock of the project reads both.
- **Something holds the gem to its bytes, in the hub of every call that reads the two
  files**: the lock has a `CHECKSUMS` section, or the `gem_checksums` of each such call
  have an entry for the gem. With neither, any bytes at that path would build in that hub.
  `bundle lock --add-checksums` writes the section (Bundler 2.6 or later). `gem_checksums`
  have to be written out as a dict of strings.
- **Every `gem_checksums` entry for the gem holds it to the patched gem.** rules_ruby hands
  that sha256 to Bazel, which fails the download of any other bytes. An entry for the
  upstream gem, in any call that reads the two files, declines the gem once the patched
  one is downloaded, and the message names the call, the entry and the sha256 to write
  there. socket-patch does not edit the call: write the value, and run the command again.
  A dry run downloads no gem, so it cannot see this condition and lists the gem as one the
  run would vendor. No undo puts the old value back: after `vendor --revert`, `rollback` or
  `remove` the build fails on the entry (`Checksum was ... but wanted ...`) until it holds
  the upstream sha256 again or is deleted, and the undo says so in a warning
  (`vendor_gem_bazel_checksum_left`).
- **The lock names a Bundler that a hub was built with** (`BUNDLED WITH`): 2.6 or later of
  the 2 line, or one of the 4 line. rules_ruby installs the Bundler of the lock in the hub
  and runs it there. Built with 2.6.9 and 4.0.15, which both hold the gem to the lock's
  `CHECKSUMS` line; an older one, and a lock that names none, is declined.
- **The lock holds the gem as its ruby-platform entry** and not as platform gems.

Before any of these, the gem meets what vendored mode refuses for every gem
([Ruby gems: gems vendored mode refuses](#ruby-gems-gems-vendored-mode-refuses)): a native
extension, a declaration that cannot be edited and the rest answer as they do outside Bazel.

**What it costs.** The run says both in a warning (`vendor_gem_bazel_file_source`):

- **Bundler by itself does not install from that source.** `bundle install` on a machine
  that has not installed the gem fails, and so does every `bundle lock --update` (measured
  with Bundler 4.0.15). On a machine that installed the gem before the patch, Bundler keeps
  that installed copy: `bundle install` passes there and the program runs the unpatched
  gem, with no error. The checkout then builds its gems through Bazel only. Hosted mode
  serves both builds. A run that vendored nothing but such gems names the Bazel build as
  its next step, and no reinstall.
- **Bazel does not watch the committed gem.** An output base that fetched the hub before
  keeps building what it fetched when the gem alone changes afterwards, never the changed
  bytes. A change of `Gemfile.lock` fetches the hub again, and so does a new output base.
  An output base that fetched a damaged gem likewise keeps failing after `repair`, until
  it fetches the hub again (`bazel clean --expunge`).

**The other commands.** A later run passes and writes nothing. `vendor --check` holds the
committed gem to the patch, by its patched files, and to the sha256 of the ledger, and
`repair` downloads it again. `vendor --revert`, `rollback` and `remove` take the source off
the `Gemfile`, put the lock's entry back into its section where Bundler sorts it, with its
`DEPENDENCIES` entry and its `CHECKSUMS` line as they were, and delete the directory of the
patch: byte for byte for a lock whose entries are in Bundler's own order. A file of the two
that names the source nowhere has been put back already, by hand or by git, and the other
goes back by itself. A file that still names it and whose `source:` or `GEM` section is no
longer what the run wrote leaves both alone with the gem (`vendor_lock_entry_drifted`); the
gem's `CHECKSUMS` line is put back as it was whatever it holds by then. A newer patch of the gem takes the source over in place, and a vendored
scan takes over a hosted pin of the gem. `list` and `vex` show the gem as vendored; `vex`
says `not_affected` of it, and the flow below holds that document to the patched build.
`vex` holds the committed gem to its patched files; only `vendor --check` holds it to its
bytes as well, which a fresh build does too.

With `--allow-vendored-in-bazel` vendored mode writes what it writes in every other project,
the unpacked copy named by its path, which this hub does not build.

Not covered: `rb_bundle_fetch` in a `WORKSPACE` file, a project below the Bazel root, a gem
locked as platform gems and a lock of a Bundler older than 2.6, which are declined; Windows,
releases of rules_ruby other than 1.0.0-rc2, and a Bundler inside the hub other than 4.0.15
and 2.6.9, which were not run.
[`ruby.rs`](../crates/socket-patch-cli/tests/e2e_bazel_build/ruby.rs) builds the form on a
real Bazel, written by hand and written by the command.

## Ruby gems: hosted mode

`scan --mode hosted` makes Bundler install a patched gem from that patch's own gem source on
the patch registry. It edits the `Gemfile` (or `gems.rb`) and its lock, and nothing else.

Hosted mode is the recommended mode for a Ruby project. One limit to know, which vendored
mode shares: a gem the lock pins only as precompiled platform gems (nokogiri under a
default Bundler lock) is patched only when one fix has a published patch for every platform
the lock names. Otherwise the run changes nothing for that gem, warns and still exits 0 (see
"Precompiled platform gems" below); `--mode agent` patches such a gem where it is installed,
rebuilding its extension from source (see
[Ruby gems: native extensions](#ruby-gems-native-extensions)).

**The Gemfile.** The gem's declaration gains one option, `source:`, after its last argument.
The rest of the declaration stays byte for byte: the version requirement, the other options,
the quoting, the comment, the indentation and the `group` block around it.

```ruby
# before
gem "rack", "~> 2.2.3"       # web server interface
# after
gem "rack", "~> 2.2.3", source: "https://patch.socket.dev/patch-registry/gem/<token>/<patch-uuid>/"       # web server interface
```

The same goes for a declaration in parentheses (`gem("rack", "2.2.3")`), one that continues
over several lines (the option goes after the last argument, on that argument's line), one with
a trailing `if` / `unless` modifier (the option goes before the modifier), and one followed by
another statement after a `;`.

A patched gem the Gemfile does not declare (a dependency of another gem) gets one line at the
end of the file, after one blank line:

```ruby
gem "nokogiri", "1.13.6", source: "https://patch.socket.dev/patch-registry/gem/<token>/<patch-uuid>/", require: false # added by socket-patch (transitive dependency)
```

`require: false` keeps `Bundler.require` from loading the gem at boot, which it did not do
before the line was there; the gems that depend on it load it as they always did. The line is in
the default group, so `bundle install` installs the gem in every environment, including one that
leaves out the group of the only gem that depends on it.
If the new line would fall after `__END__` or inside an unfinished comment or literal, the
scan skips that gem and leaves both files alone. Move the data to a separate file or close
the comment or literal before trying again.

**The lock.** The lock is edited to what Bundler itself writes for that Gemfile, so the pair
installs under frozen and deployment mode (`BUNDLE_FROZEN=true`, `bundle install --deployment`,
`bundle config set frozen true`) as it is committed:

- the gem's spec moves to a `GEM` section whose `remote:` is the patch's source (a lock written
  by Bundler 2.2 or later), or that source joins the `remote:` lines of the lock's one `GEM`
  section (a lock written by Bundler 1.17 to 2.1);
- its `DEPENDENCIES` entry keeps the requirement the Gemfile declares and gains `!`
  (`rack (~> 2.2.3)!`); a transitive gem gets the entry `nokogiri (= 1.13.6)!`;
- where the lock has a `CHECKSUMS` section (Bundler 2.6 and later), the gem's entry holds the
  sha256 of the patched gem. A lock without the section cannot record it: the gem is pinned by
  its source alone, and the scan says so once (`redirect_gem_no_checksums_section`).

A lock records the Bundler that wrote it (`BUNDLED WITH`), not the one that installs it, so the
lock is converged for the one that wrote it. For a lock written by Bundler 1.17 to 2.1 the scan
says which Bundler the pair is for (`redirect_gem_merged_lock_layout`): later Bundlers deprecate a
`GEM` section with several remotes and from 2.5 on refuse it under frozen mode. If a newer
Bundler installs the project, run `bundle lock` with it and re-run the scan.

The scan output names what it changed:

```text
Added `source:` to 2 gem declarations in Gemfile (puma and rack); added 1 line for the transitive dependency nokogiri.
```

**A patched gem stays at its version.** The patch's source serves the patched version and no
other, and it is now the gem's only source. So Bundler sees nothing newer for that gem:
`bundle outdated` no longer lists it and `bundle update`, with or without the gem's name, leaves
it where it is, even when the Gemfile requirement is a range (`"~> 3.1"`) and upstream has
released a later version. A gem that was a transitive dependency no longer floats with the gems
that depend on it either: its added line pins the exact version, so a later release of a parent
gem that needs a newer version of it is held back too, or fails to resolve. Gems that do not
depend on a patched gem update as before.

The run says which gems it now holds when it wires them, on stdout under the line above:

```text
Bundler now takes rack from its Socket patch source only, which serves the patched version and no other: `bundle outdated` no longer lists it and `bundle update` cannot move it. To move it to a newer release, run `socket-patch rollback pkg:gem/rack@3.1.8`, then `bundle update rack`, then `socket-patch scan` again.
```

To take a newer upstream release of a patched gem (a later security release included), undo that
gem's pin, update it, and scan again, which patches the new version if it still needs a patch:

```sh
socket-patch rollback pkg:gem/rack@3.1.8
bundle update rack
socket-patch scan
```

Name the gem: `socket-patch rollback` with no argument undoes every patch in the project. The
line is printed by the run that wires the gem (`--dry-run` prints what the run would hold,
without the steps); a re-scan that changes nothing does not repeat it, and `--json` output does
not carry it. `socket-patch list` shows the gems on a hosted patch at any time.

**When a gem is left alone.** The scan never writes a pair Bundler would refuse. A gem it cannot
wire is skipped, neither file changes for it, and the warning says why and what to do:

| Warning | The gem is skipped when |
|---|---|
| `redirect_gem_unrecognized_declaration` | its declaration cannot be edited in place: a heredoc or a `do` block among its arguments, an option whose value is an `if` or `unless` expression (`require: if … end`), other code before it on its line, a last argument that may be an options hash (`gem "rack", OPTS`). Write it as one `gem "<name>", …` call with literal arguments on a line of its own. |
| `redirect_gem_source_option` | the declaration already selects a source (`source:`, `git:`, `github:`, `path:`, a `**opts` splat that may hold one), sits inside a `source` / `git` / `github` / `path` block, or the lock resolves the gem from a `GIT` / `PATH` section. Bundler allows one source per gem. Also a lock entry still pinned to the patch registry after the declaration lost its `source:` option: the gem is not patched then, see "Keep the Gemfile and the lock together" below. |
| `redirect_gem_declared_more_than_once` | the Gemfile declares it more than once. Merge the declarations into one. |
| `redirect_gem_declaration_not_visible` | the lock lists it as a direct dependency, but it is declared where the scan cannot edit: an `eval_gemfile`d file, a loop, a gemspec. Declare it with a literal `gem "<name>"` line in the Gemfile, in place of any other `gem` call that declares it (a gemspec's development dependency stays), or patch it with `--mode agent`. Vendored mode refuses it for the same reason. Over a lock that still resolves the gem from the patch registry, the warning also names `bundle install` without frozen mode, for a declaration that was removed. |
| `redirect_gem_loaded_project_owns_gem` | the Gemfile has no declaration of it and loads another project's `Gemfile` or `gems.rb` with `eval_gemfile` (a nested project that loads the root `Gemfile`), whose lock locks the gem too. Run the hosted scan in that project, then `bundle install` here; after that the gem is reported as already on its hosted patch and the warning is gone. When the two locks hold different versions of the gem, bring them to one version first, or use `--mode agent`. See "Ruby gems: a second lock for the same Gemfile" below. |
| `redirect_gem_dependency_not_locked` | the Gemfile declares it and the lock's `DEPENDENCIES` does not list it. Run `bundle lock` and re-run. |
| `redirect_gem_lock_unconvergeable` | the lock cannot be brought in line with the Gemfile: it has no `BUNDLED WITH` section to say which layout its Bundler accepts, or a Bundler < 2.2 lock lists its sources in an order the Gemfile's `source` lines do not explain. Run `bundle lock` with your current Bundler and re-run. Also a Gemfile with more than one top-level `source` line: Bundler 2.2 to 2.7 lock all its gems in one `GEM` section that names every source, which hosted mode does not rewrite, and `bundle lock` writes the same lock again. Keep the source that serves the gem as the one top-level `source` and move each other one into a `source "<url>" do … end` block around the gems that come from it (Bundler's own deprecation warning asks for the same), then run `bundle lock` and re-run; or use `--mode agent`. A Bundler 2.2 release before 2.2.25 keeps the one section even then, so run that `bundle lock` with a later Bundler; the warning says so when the lock was written by one. |
| `redirect_gem_platform_unsupported` | the lock holds platform-specific builds of the gem (`nokogiri (1.18.10-x86_64-linux-gnu)`) and no one fix has a patch for every one of them. The warning names the builds the lock holds and says which of them have no patch, or which fix patches which. See "Precompiled platform gems" below. |

`--mode agent` can still patch a gem hosted mode skips. `--mode vendored` can too, unless it
refuses the gem itself (see "Ruby gems: gems vendored mode refuses").

**Precompiled platform gems.** Bundler installs a gem such as nokogiri as a precompiled platform
gem, and the lock then has one entry per platform the project supports, usually with no plain
`nokogiri (1.18.10)`:

```text
    nokogiri (1.18.10-arm64-darwin)
      racc (~> 1.4)
    nokogiri (1.18.10-x86_64-linux-gnu)
      racc (~> 1.4)
```

A fix for such a gem is one patch per gem: the patch of the ruby gem, and a patch for each
platform gem that was built from it. Each has its own patch UUID and its own record
(`pkg:gem/nokogiri@1.18.10?platform=arm64-darwin`). A platform gem's patch is the upstream
platform gem with the fix's files replaced, under the same file name. The patch registry of any
of those patches lists and serves every gem of the fix.

When one fix has a patch for every build the lock names, the scan wires the gem like any other.
The Gemfile edit is the same, and its `source:` is the registry of the ruby gem's patch, whichever
platforms the lock names. Every platform entry moves to that registry's `GEM` section with its
dependency lines (and a plain `nokogiri (1.18.10)` entry beside them moves too), `DEPENDENCIES`
gains the `!`, and each `CHECKSUMS` entry takes the sha256 of its own platform's patched gem.
Before it writes, the scan reads what that registry lists for the gem (one small request per
such gem) and moves the gem only when the registry serves every locked build with the sha256
the lock is about to pin. `bundle install` then fetches the one patched platform gem of the
machine it runs on and compiles nothing, in frozen and deployment mode too. The run reports each
locked build under its own patch: `--json` has one `applied` event per build, and the run's
`--vex` attests each build by its own patch UUID. A later `socket-patch vex` does the same. The
lock holds the one registry, so the command asks the patch service which patch each locked build
belongs to (it needs the network for such a gem). It checks the build this machine installed
against that build's own patch, and attests the builds this machine does not install from the
lock's pin. While the installed build fails its check, it attests no build of the gem.

When the patch of the ruby gem is not available to the run (it is not offered to the
organisation, say) while every locked build has its own, the gem is moved all the same: any
patch registry of a fix serves every gem of it, so the registry of the first locked build's
patch becomes the `source:`. The run says so with `redirect_gem_member_registry`, naming the
platform: that line of the Gemfile changes if that platform leaves the lock. A gem moved this
way stays on that registry when the ruby gem's patch turns up later, since the pair works as it
is.

Adding a platform later is Bundler's own step: `bundle lock --add-platform <platform>` resolves
the gem from its one source, the patch registry, and adds the entry of that platform's patched
gem with its checksum. The Gemfile does not change, and the next scan reports the new build
under its patch.

The gem is skipped with `redirect_gem_platform_unsupported`, and neither file changes, when the
scan cannot move every locked build together:

- a locked build has no usable patch: none is published for it yet, its patched gem is still
  being built, or its patch was withdrawn. A machine of that platform would otherwise be sent to
  a registry that has no gem for it;
- the locked builds are patched by different fixes and no one fix covers them all. Bundler takes
  a gem from one source;
- the patch registry does not serve what the lock would pin, could not be read, or was not read
  by the run. A gem is never pinned to a registry the run did not look at.

The warning names the builds the lock holds and which of these is the case. Remove the platform
from the lock if the project does not need it (`bundle lock --remove-platform <platform>`) and
re-run, or wait for the patch. A lock that already takes the gem from a patch registry is left as
it is, and the warning then names the way back: `socket-patch rollback pkg:gem/<name>@<version>`
puts the gem on its upstream registry again.

`socket-patch get <patch uuid> --mode hosted` (or `--mode vendored`) for one patch of such a gem
takes the whole fix: the patch asked for, and the fix's patch for every other build the lock
names.

**Undoing it.** `rollback` and `remove` take the option (or the added line) off again and
restore the lock: the pair is the pre-scan pair byte for byte, with LF or CRLF line endings.
An added line is recognized by its `# added by socket-patch (transitive dependency)` comment, so
it is still removed whole after a formatter has wrapped the call over several lines or a linter
directive follows the comment (`… (transitive dependency) # rubocop:disable Layout/LineLength`).
Keep the marker at the start of a comment on one of the call's lines. If the marker is
damaged, moves later in a comment or sits on a line of its own immediately above or below
the call, the undo refuses that gem. It also refuses a marked call that shares a line with
other code or whose end it cannot find. Restore the original call and marker, then retry.
Without a marker, the undo removes only the `source:` option. Separate linter comments above
and below the call stay in the file along with any blank line before them.

**Projects pinned by socket-patch 5.0 or 5.1.** Those releases replaced the declaration with a
`source "<url>" do … end` block that declares the exact version. Such a pin keeps working: a
re-scan leaves the block as it is (and brings a lock that never followed it in line), and
`list` and `vex` read it. The block does not hold the declaration it replaced, so `rollback` /
`remove` bring the gem back as the exact pin `gem "<name>", "<version>"` and say so
(`upstream_gem_declaration_pinned`): if the requirement was a range such as `~> 2.2`, put it
back by hand and run `bundle lock`.

**Keep the Gemfile and the lock together.** Bundler takes a gem from the source its Gemfile
declaration names; a lock that names another source is out of date to it. If the Gemfile loses
the `source:` option while the lock keeps the patch's `GEM` section (a `git checkout` of one
file, or a merge that took the other side of the Gemfile), a frozen install fails with "the list
of sources changed" and an ordinary `bundle install` rewrites the lock and installs the
unpatched gem (Bundler 1.17.2, 2.1.4, 2.4.22, 2.5.23 and 4.0.15 all do; the same holds for a
vendored gem whose Gemfile loses its `path:`). `vex` therefore attests a gem only when the
Gemfile (or `gems.rb`) beside the lock gives it the source the lock resolves it from. Otherwise
it warns `patched_ref_unattributable`, naming the gem and what the Gemfile says instead, and
writes no statement for it. To patch the gem again, run `bundle install` once without frozen
mode so the lock follows the Gemfile, then re-run `socket-patch scan` (or `vendor`): a hosted
scan skips a gem whose lock entry is still pinned to a source (`redirect_gem_source_option`).
That scan reports the gem as skipped (`redirect_unconfirmed`), not as patched, and its `--vex`
writes no statement for the gem. Where the lock keeps the gem in a `GEM` section of the patch
registry alone (Bundler 2.2 and later), its warning names this state and the same way back.
`rollback` and `remove` still see and unwind a hosted lock section left this way.

## Ruby gems: a second lock for the same Gemfile

Hosted and vendored mode edit one pair: the `Gemfile` (or `gems.rb`) Bundler
loads by default, and its lock. Some projects keep another lock that Bundler
resolves from the same `Gemfile`:

- a dual boot, where `Gemfile.next` is a link to the `Gemfile` or loads it
  with `eval_gemfile`, and has `Gemfile.next.lock`;
- bootboot's `Gemfile_next.lock` (`<manifest>_next.lock`), selected with
  `DEPENDENCIES_NEXT=1`;
- a nested project, or a gemfile under `gemfiles/`, whose manifest loads the
  root `Gemfile` with `eval_gemfile` and has a lock of its own (looked for up
  to three directories below the project).

socket-patch doesn't write that lock. The line a scan adds for a transitive
gem pins one version, and the other lock may resolve another, so only Bundler
can bring it in line. Until it does, a frozen or deployment install under the
other lock fails ("The list of sources changed").

The run names each such lock that is out of step, with the command that
updates it:

```text
Gemfile.next.lock is also resolved from Gemfile (Gemfile.next is a link to it),
and socket-patch edits only Gemfile and its own lock: [...] Run
`BUNDLE_GEMFILE=Gemfile.next bundle install` and commit Gemfile.next.lock
```

- A hosted scan (`redirect_gem_other_lock_out_of_date`) and a vendored run
  (`vendor_gem_other_lock_out_of_date`) warn while the other lock doesn't name
  the patch source the `Gemfile` now has. That includes a lock still on the
  other mode's source of the same patch, after a switch between hosted and
  vendored mode. Once the lock is updated, the next run is quiet.
- `rollback`, `remove` and `vendor --revert` warn, under the same codes, when
  the other lock still names the source they took out of the `Gemfile`. A lock
  that was never updated needs nothing and isn't named.

When the project's `.bundle/config` sets `BUNDLE_GEMFILE`, that setting
outranks the environment variable, so the command is
`bundle install --gemfile=Gemfile.next` instead. Only the project is searched:
a link that leads out of it isn't followed.

The warning doesn't change the exit code. A `Gemfile.next` that is a separate
file with its own declarations is another manifest: its lock isn't affected
and isn't named. A path that `eval_gemfile` computes isn't followed. The
warning prints a command, so a lock whose path holds anything but letters,
digits and `. _ - + @ /` isn't named either.

### The nested project's own scan

A scan from the root of a checkout also runs in the nested project, whose
`Gemfile` is the root one plus its own lines. The patch source of a gem the
root project locks belongs in the root `Gemfile`: the root scan puts it on the
gem's declaration there, or on the line it adds for a transitive gem, and
both are part of the nested `Gemfile` too. A line added to the nested
`Gemfile` for the same gem would be a second declaration, and Bundler then
says the Gemfile "lists the gem more than once" on every command.

So the hosted scan of the nested project leaves such a gem alone and says so
(`redirect_gem_loaded_project_owns_gem`):

```text
Gemfile loads ../../Gemfile with `eval_gemfile`, and ../../Gemfile.lock locks
tilt too: [...] Run the hosted scan in the project of ../../Gemfile, then run
`bundle install` here and commit Gemfile.lock
```

This holds for a gem the nested `Gemfile` has no declaration of, when it loads
a `Gemfile` or a `gems.rb` with a literal `eval_gemfile` path and the lock
beside that manifest locks the gem too:

- A transitive gem is left to the loaded project whatever that project
  declares.
- A gem the nested lock lists as a direct dependency is left to it when the
  loaded manifest declares the gem. Declared out of sight anywhere else, it
  keeps `redirect_gem_declaration_not_visible`.
- When the two locks hold different versions of the gem, the scan of the
  loaded project has nothing for the nested version, and a line added in the
  nested `Gemfile` would contradict the loaded project's own line once its
  version has a patch (Bundler refuses a gem declared twice with different
  requirements). The gem is left alone and the warning says so: bring both
  locks to one version and scan again, or use `--mode agent`.

A gem the nested `Gemfile` declares itself is edited where it stands, and a
gem only the nested lock resolves gets its line in the nested `Gemfile`, as in
any project. Any other loaded file (a shared `Gemfile.common`, with or without
a lock) is part of the project that loads it and changes nothing. A loaded
manifest above the nested project is read only inside a git checkout, and
never outside the repository: without one the nested scan can't tell and adds
its line as before.

A nested `Gemfile` that already holds a line an earlier hosted scan added for
such a gem (an earlier release, or a scan made outside a git checkout) keeps
it: the scan doesn't refresh or remove it, and the warning names the command
that does, `socket-patch rollback pkg:gem/<name>@<version>` in the nested
project, followed by the scan of the root and `bundle install`.

A file the nested `Gemfile` loads is followed to the files it loads in turn,
so a root `Gemfile` reached through a shared `Gemfile.common` counts. A lock
of a loaded project that isn't readable text is taken to lock every gem.

The warning is given until the nested lock is updated. Once the nested lock
and the root lock both take the gem from the patch source, the gem is on its
hosted patch in the nested project too, and the nested scan reports it that
way: it is counted among the packages already on hosted patches, its
advisories are counted as fixed, and the warning is gone. The scan still
writes nothing for the gem. In `--json` its event is `skipped` with
`redirect_gem_loaded_project_owns_gem` as the `errorCode` and a reason that
says it is already on its hosted patch through the loaded project. A fresh
install of the nested project takes the patched gem from the lock.

"Updated" means in step with the root `Gemfile`, as Bundler checks it: the
nested lock names the same source URL as the `source:` option on the gem's
line in the root `Gemfile`. A nested lock that names the patch source under
an older access grant, after a root scan refreshed the URL, still needs
`bundle install`, and the warning keeps saying so. The warning also stays
when the nested `Gemfile` loads the root one under a condition
(`eval_gemfile "../../Gemfile" if ...`): the root lines may then not be part
of it.

`bundle install` keeps a copy it had already installed, though, so the nested
project's own gem home can still hold the unpatched gem after its lock is
updated. Once the nested lock and the loaded project's lock both take the gem
from the same patch source, the nested scan checks those copies like the ones
of a gem it redirected itself (see
"Ruby gems: gems already installed"): a stale copy that is the nested
project's own is replaced with the verified patched gem, and any other is
flagged `redirect_gem_stale_install` with the files to remove. A scan from the
root of the checkout runs in the nested project too, so running it again after
the nested `bundle install` is enough. Before the nested lock is updated its
copies are what that lock asks for, and they are left alone. They are left
alone as well when the loaded project is no longer on that patch (it was
rolled back, or moved to another patch) and the nested lock hasn't followed
yet: the next `bundle install` there moves the lock again.

### Rolling back in the nested project

The unwind follows the same rule. `socket-patch rollback` and
`socket-patch remove` in the nested project leave a gem alone while the root
`Gemfile` still gives it its patch source: the nested lock follows that line,
and a lock moved back on its own would contradict the `Gemfile` Bundler
evaluates, so the nested frozen install would fail. The gem is refused, the
nested pair stays byte-identical and the run exits 1:

```text
Error: Cannot restore pkg:gem/rack@3.2.9 to its upstream registry entry:
Gemfile loads ../../Gemfile with `eval_gemfile`, which gives rack its patch
source, and Gemfile.lock follows it. [...] Run `socket-patch rollback
pkg:gem/rack@3.2.9` in the project of ../../Gemfile, then run `bundle install`
here, and commit Gemfile.lock
```

A gem the nested `Gemfile` wires itself is restored in the nested pair as in
any project, in the same run.

A bare rollback from the root of the checkout covers both projects. It takes
the source out of the root `Gemfile` first, names the nested lock
(`redirect_gem_other_lock_out_of_date`) and then restores the nested lock too;
run the `bundle install` it names to finish. Such a run always rolls back a
project before the ones that load its manifest, wherever they sit in the
checkout, and `--dry-run` previews the same outcome without writing anything.

The rule reads the loaded files as the scan does: literal `eval_gemfile` paths,
followed through the files they load, and a file above the nested project only
inside a git checkout. A loaded file that isn't a project's manifest (a shared
`Gemfile.common`) and names a patch source for the gem counts too; the message
then asks for that line to be edited by hand.

`socket-patch vex` in the nested project attests such a gem once the nested
lock names its patch source and the patched gem is installed there. It reads
the `Gemfile` the way Bundler does: the root `Gemfile` it loads with a literal
`eval_gemfile` path is part of it, so the `source:` the root scan wrote there
is the nested project's declaration too. This holds for a gem the nested
`Gemfile` doesn't declare itself; one it declares is judged by its own lines,
as in any project.

`vex` follows an `eval_gemfile` call only when Bundler is sure to make it: a
literal path, the call alone on its line, and not inside a conditional or a
`source ... do` block (a `group` block is fine). A gem declared only in a file
loaded any other way gets no statement, and neither does one declared in a
root `Gemfile` that names its lock with `lockfile`.

### The nested project's own vendored run

Vendored mode follows the same rule. It wires a gem the `Gemfile` doesn't
declare with a managed block at the end of the `Gemfile`, and the root
project's block is part of the nested `Gemfile` too. Bundler reads the block's
`path:` against the root `Gemfile`'s directory, so the nested project loads
the root's vendored copy once its lock is updated, and needs no block of its
own. A second block in the nested `Gemfile` makes every frozen install fail
("The list of sources changed"), and once the two blocks name different
patches Bundler refuses every command ("You cannot specify the same gem twice
coming from different sources").

So a vendored run in the nested project (`vendor`, `scan --mode vendored`,
`get --mode vendored`) skips such a gem with
`vendor_gem_loaded_project_owns_gem`, downloads nothing for it and exits 0:

```text
Gemfile loads ../../Gemfile with `eval_gemfile`, and ../../Gemfile.lock locks
rack too: [...] Vendor rack in the project of ../../Gemfile, then run
`bundle install` here and commit Gemfile.lock
```

The cases are the ones of the hosted scan above: a transitive gem is left to
the loaded project, a direct dependency only when the loaded manifest declares
it (otherwise `gemfile_declaration_not_editable`), and a gem the two locks
hold at different versions is left alone with the advice to bring both locks
to one version or use `--mode agent`. A gem the nested `Gemfile` declares
itself is vendored where it stands. Outside a git checkout a manifest above
the nested project isn't read, and the nested run adds its block as before.

A nested `Gemfile` that already holds a managed block for such a gem (from an
earlier release, or a run made outside a git checkout) keeps it: the run
doesn't update or remove it, and the skip names the command that does,
`socket-patch rollback pkg:gem/<name>@<version>` in the nested project,
followed by the vendored run in the root project and `bundle install`.

The same command comes first when the nested `Gemfile` holds a line a hosted
scan added for the gem: the gem stays in hosted mode until that line is taken
out. A plain `socket-patch vendor` that would move the nested project's hosted
gems to vendored mode is refused whole while such a gem is among them.

`socket-patch vex` in the nested project doesn't attest the root project's
vendored copy: the copy is outside the nested project, and `vex` in the root
project is the one that checks it. The nested run says so
(`patched_ref_invalid`, "the copy belongs to the project of ../../Gemfile")
and attests the gems the nested project vendors itself.

After `bundle install`, the nested `Gemfile.lock` names the root project's
copy (`remote: ../../.socket/vendor/gem/<uuid>/<name>-<version>`). That copy
and its ledger entry belong to the root project, so `vendor --check`, `repair`
and `rollback` in the nested project don't report it as a vendored gem whose
ledger entry is missing. `vendor --check` in the nested project lists a patch
its manifest records for such a gem as skipped, and passes.

## Ruby gems: gems already installed

Bundler keeps a gem it has already installed, whatever source `Gemfile.lock` names for it. After
a hosted scan repoints the lock at the patched gem, `bundle install` still prints `Using rack
2.2.3` and "Bundle complete!" over the unpatched copy, and `bundle install --redownload` and
`bundle pristine` reinstall from the unpatched archive RubyGems kept beside it (Bundler 2.6 and
later refuse it instead, on the lock's checksum). A `vendor/cache` filled by `bundle cache` has the
same problem on every fresh checkout.

So hosted mode (`scan` / `get --mode hosted`) replaces those copies itself, right after it
rewrites the lock:

- an installed gem whose gem home is inside the project (`vendor/bundle`, a `BUNDLE_PATH` or
  `GEM_HOME` under the project), together with the `.gem` archive RubyGems reinstalls it from;
- an archive in Bundler's cache dir (`vendor/cache`, or the configured `cache_path`). It is a
  committed file: the run lists it with the files to commit.

A gem that agent mode patched in place (`scan --mode agent`, `apply`) counts too. Its files are
already the patched ones, but the archive RubyGems kept beside it is still the upstream one, and
`bundle pristine` and `bundle install --redownload` reinstall from that archive: with a
`CHECKSUMS` section in the lock Bundler removes the gem and fails on the checksum, without one it
brings the unpatched gem back. So that archive is replaced with the patched one. The installed
files are left as they are.

They are replaced with the patched `.gem` the lock pins, checked against that sha256 first. A gem
with a native extension is installed into a staging directory by RubyGems, with the Ruby that
owns the installed copy, and swapped in once it has compiled; with no such Ruby, or with
`--no-gem-native-rebuild`, it is left alone. After the scan `bundle exec` runs the patched code,
and every kind of reinstall keeps it. `rollback` and `remove` do the same with the upstream gem,
in the other order: they replace the installed copies first and write the restored `Gemfile` and
`Gemfile.lock` last. A `rollback` or `remove` that is stopped part-way (Ctrl-C or a cancelled CI
job during a native build) therefore leaves the patch wired in the project's files, over gems
that are partly replaced: the ones it got to are the upstream builds, the others still the
patched ones. Run the same command again and it finishes: it replaces the copies that are still
patched and restores the pair. To keep the patches instead, run `socket-patch scan`, which puts
the patched gems back. The same holds when the pair can't be written after the gems were
replaced (a `Gemfile` edited during the build): the run fails, says which gems it replaced
(`upstream_gem_refreshed_restore_unwritten`), and the next run finishes.
That holds in a gem home with no `cache/` directory too (Bundler 4.1's `prune` setting, an image
that deletes it, `gem cleanup`): with no archive to compare, the installed files are checked
against the patch itself, in both directions. If the patch can't be looked up during a `rollback`
or `remove`, the copy is left alone and the run warns (`upstream_gem_stale_install`), naming the
files to remove before `bundle install`.

The agent-mode record of a gem that agent mode patched stays in `.socket/manifest.json`. When the hosted scan wired
the same patch, a later `socket-patch apply` reports the gem as already patched. When it wired a
newer patch of the same version, the installed files are the newer patch's and match neither
side of the record: `apply` and `apply --check` skip the record (`patch_superseded`), name the
patch the lockfile wires, leave the copy as it is and exit 0, so an `apply` step that agent mode
added to CI keeps passing after the switch. That holds when the record's patch files are neither
committed nor served any more: `apply` goes on without them.

A project whose `Gemfile` names a private gem server as its source (`source
"https://gems.example.com"`) locks its gems under that server, not rubygems.org. `rollback` and
`remove` do not ask a server they were not told about, so for such a gem:

- On a lock with a `CHECKSUMS` section they need the upstream gem's sha256 to restore the lock, and
  refuse until `SOCKET_RUBYGEMS_URL` names that server (its credentials go in the URL, and are
  never printed):

  ```sh
  SOCKET_RUBYGEMS_URL=https://gems.example.com socket-patch rollback pkg:gem/rack@3.1.8
  ```

  The checksum is then read from the server's compact index (`info/<name>`), the `Gemfile` and
  lock come back byte for byte, and the installed copy is replaced with the upstream gem
  downloaded from that server. The index may write the sha256 as hex, as rubygems.org does, or
  as base64, as a static index built with `gem generate_index` does; Bundler reads both too.
- On a lock without `CHECKSUMS` (Bundler 2.5 and older) the pair is restored without the setting.
  Nothing then gives the upstream gem's sha256, so the installed copy is checked against the patch
  itself: a copy that still holds the patched build is left as it is and named by
  `upstream_gem_stale_install`, with the files to remove before `bundle install` (Bundler keeps
  the copy otherwise). With the setting, the copy is replaced as above.

Vendoring a gem that was hosted (`vendor`, `scan --mode vendored`) leaves the installed copies as
they are: Bundler loads the vendored copy from then on. When that vendored gem is later unwound
(`rollback`, `remove`, `vendor --revert`), Bundler loads the installed copy again, so the unwind
puts the upstream gem back there too (for a gem locked as precompiled platform gems, the upstream
platform gem of the build that is installed). The same holds for a gem that agent mode patched in place
before `scan --mode vendored` (or `get --mode vendored`) took it over: the unwind reinstalls the
upstream gem over the patched files in the project's own gem home, and warns about a copy it
leaves (a shared gem home, `--no-gem-install-refresh`). That covers a copy that holds an earlier
patch than the one that was vendored (the patch service replaced the patch between the two
scans): any source file the vendored patch changes that is in the copy with content other than
the upstream gem's marks the copy. A file of those that you edited by hand marks it too, and the
reinstall replaces the whole gem directory, as `bundle pristine` does. A gem that was only ever
vendored still
has the upstream build installed, and its unwind changes nothing in the gem home. When
`rollback` can prove that (the installed copy's archive in the gem home is the upstream gem
from rubygems.org, and the files the patch changes are unpatched), it does not count the gem in
its "keeps its patched bytes in installed trees" note or its `reinstall_required` warning:
there is nothing to reinstall.

A lock that names only the `ruby` platform (`PLATFORMS ruby`, with nokogiri locked as the plain
`nokogiri (1.18.10)`) is what `bundle lock` writes under `force_ruby_platform`, and what older
projects still carry. On a machine without that setting Bundler still installs the precompiled
gem for the machine (`nokogiri-1.18.10-x86_64-linux-gnu`), prints "platform specific gems are
getting installed, yet the lockfile includes only their generic ruby version", and loads that
copy. The lock never names it, so for a gem locked that way socket-patch also looks at the
platform gems installed in Bundler's gem homes: the scan replaces such a copy with the patched
gem for that platform, checked against the sha256 the patch registry lists for it, and
`rollback` and `remove` put the upstream platform gem back, checked against the sha256
rubygems.org lists. If the scan has grants for that platform, the index must match at
least one grant's gem checksum. A grant without a gem checksum uses the artifact digest.
For a Linux prebuild the exact registry spelling wins. When the registry lists only the
other spelling (`-linux` or `-linux-gnu`), a refresh also checks that the gemspec in the
installed archive matches the replacement. A missing or conflicting checksum leaves the scan to check the
installed files against a patch record. If neither check is conclusive, the scan leaves the copy in
place, reports `redirect_gem_install_unverified` and withholds the gem from `--vex`.
Check that the registry lists the patched build for this platform. If a checksum is
available, restore the archive in the gem home and scan online. If no patched prebuild
exists and the gem supports a source build, consider `force_ruby_platform: true` and
reinstall in a clean project-local gem home.

If `PLATFORMS` also lists a specific platform, Bundler takes the exact build in the lock.
For a plain `nokogiri (1.18.10)` entry the scan then leaves other projects' prebuilds alone.
Bundler's global `force_ruby_platform` setting has the same effect. An explicitly empty
app setting disables it even if the environment or global config enables it.
A single unconditional `force_ruby_platform: true` in the active manifest or a literal
`eval_gemfile` include excludes that gem's prebuilds. Comments and literal false values
do not force the ruby platform. Conflicting declarations leave the choice uncertain.
`vex` and `apply --check` leave such a copy out too, in a narrower case: the ruby platform
is forced (the setting, or the gem's own `force_ruby_platform: true`), the lock names the gem
as its ruby gem alone, the ruby gem is installed, and the copy sits beside it in the project's
own Bundler path (`bundle config set --local path vendor/bundle`). A precompiled copy of that
version left there by an earlier install then does not withhold the gem's statement.
`bundle clean` removes it. The copy is still checked in a gem home other projects or plain
RubyGems load from, when a standalone bundle or another lock of the project may load it, and
when only a specific platform in the lock rules it out.

The scan may be unable to determine which gem Bundler loads if an argument is
incomplete, options are computed or the manifest evaluates additional Ruby code.
A conditional declaration or an include the scan cannot follow can also hide the
choice. In these cases the scan leaves the prebuild alone, warns and withholds
the gem from `--vex`. With a dynamic gem name, options such as `**opts` may apply
to any gem. On unwind, if Bundler's active manifest or the
setting is uncertain, `upstream_gem_stale_install` warns that a prebuild may still be
patched. Check which copy Bundler loads before changing a shared installation.

A `vendor/cache` archive of a platform gem the lock does not name stays untouched
during scan and unwind. For an installed prebuild, scan checks both the installed
and registry names if their Linux platform spellings differ. The warning
`redirect_gem_unlisted_cache` says whether the archive differs from the patched checksum
or the checksum is unavailable and the archive could not be verified. On unwind, a
mismatch with the verified upstream checksum triggers `upstream_gem_stale_cache`.
Bundler can reuse a file already in the cache. Delete a stale archive and run
`bundle cache` before reinstalling.

Nothing is changed when the patched gem cannot be downloaded or verified: the run still exits 0
and warns (`redirect_gem_stale_install`), naming the files to remove by hand. `--dry-run` only
says what it would replace. `--no-gem-install-refresh` (or `SOCKET_NO_GEM_INSTALL_REFRESH=1`)
turns the refresh off.

Removing those files can leave a gem directory behind with no gemspec: after a project moves from
a precompiled build to the `ruby` platform build, `gems/nokogiri-1.16.0-x86_64-linux/` stays next
to the patched `gems/nokogiri-1.16.0/`. RubyGems and Bundler load a gem by its
`specifications/` entry, so nothing loads that directory, and `socket-patch vex` and
`apply --check` don't count it as an installed copy. `bundle clean --force` deletes it.

`bundle install` installs into the gem home of the Ruby that runs it. After a Ruby upgrade
`vendor/bundle` can still hold the tree of the earlier Ruby (`vendor/bundle/ruby/3.2.0` next to
`ruby/3.3.0`), and a gem with a native extension in that tree can only be rebuilt by the Ruby
that installed it. When the scan finds no such Ruby, its warning names the gem directory to
remove as well (`rm -rf <gem directory> <gemspec> <archive> && bundle install`), so no unpatched
copy is left behind whichever Ruby runs `bundle install`; to keep the tree, re-run the scan with
that Ruby first on `PATH`. A gem directory that already lost its gemspec, and that the scan
tried and failed to replace, is reported the same way: the warning names the directory to
remove, and no re-run, which could not replace it.

A scan that leaves a copy for another reason (`--no-gem-install-refresh`,
`--no-gem-native-rebuild`, a patched gem it could not download, a build that failed) does not
know which Ruby will run `bundle install`. When the stale copy's tree has another Ruby's beside
it, the warning names the gem directory to remove there too, which leaves no unpatched copy
whichever Ruby that is. With one tree only, and for a default gem of the Ruby, the command stays
`rm -f <gemspec> <archive> && bundle install`.

Gems in a gem home **outside** the project (the system gems, `~/.gem`, an rbenv or asdf home) are
not touched: another project on the machine may use the same copy. The run prints one warning
naming them. Either install the project's gems into the project, where Bundler fetches the patched
ones:

```
bundle config set --local path vendor/bundle && bundle install
```

or re-run with `--gem-refresh-shared` (or `SOCKET_GEM_REFRESH_SHARED=1`) to replace the copies in
the shared gem home. Another project that pins the upstream build of the same gem version then
loads the patched code too, and its `bundle pristine` fails on the checksum until it is patched
as well.

`rollback` and `remove` take `--gem-refresh-shared` as well, on the run that removes the patch:
it then puts the upstream gem back in the shared gem home. Without it the run warns that the
shared copy still holds the patched build. Running the command again doesn't help, because the
patch is already removed and there is nothing left to roll back. The warning names what to run
instead: the `bundle config` line above, or an `rm -f` of the gem's `specifications/` entry and
its `cache/` archive followed by `bundle install`, which fetches the upstream gem into the shared
gem home. Another project that still pins the patched build of that gem version then loads the
upstream code; a `socket-patch scan` there reports it, and `--gem-refresh-shared` on that scan
puts the patched build back.

A shared gem home also holds gem versions this project doesn't use: the gems Ruby ships (`rake`,
`rexml`, ...) and the versions other projects installed. Hosted and vendored mode patch what
`Gemfile.lock` resolves, so a version the lock doesn't list is skipped, never a failure: hosted
mode warns `redirect_gem_version_not_locked`, vendored mode reports a `skipped` event with
`vendor_gem_version_not_locked` and doesn't download its patch. The run exits 0.

Agent mode (`apply`, and the apply step of `scan --mode agent` and `get`) patches installed gems
in place, and follows the same principle. It writes the copies Bundler loads for the project and
no other:

- With a Bundler `path` (`bundle config set --local path vendor/gems`, `BUNDLE_PATH`) or
  deployment mode, Bundler installs the project's gems into that path, and `apply` patches them
  there. A copy of the same gem version in a shared gem home is left alone: Bundler never loads it
  for this project, and another project may. The same goes for the gem home a `BUNDLE_PATH` in
  the environment names when the project's `.bundle/config` sets a `path` of its own: Bundler
  reads the project's config first, so that gem home is not the project's. `apply` does not
  write it, and `vex`, `apply --check` and the hosted check for unpatched installed gems do not
  judge it. Two kinds of gem are the exception, because Bundler
  loads them from the gem home they are installed in under any path, so `apply` patches them
  there: a default gem, one Ruby ships as part of itself (`json`, `uri`, `set`), and Bundler
  (every installed version of it). A bundled gem (`rexml`, `rake`) is an ordinary gem that Ruby
  merely ships along, and follows the ordinary rule. The exception stops once `vendor/bundle`,
  the default path, holds the project's gems: `apply` then looks only there, and neither a
  default gem nor Bundler is patched.
- With no `path`, Bundler installs into the shared gem homes and loads the project's gems from
  them, so `apply` patches them there. Another project that uses the same gem version then runs
  the patched code too. Set a `path` (the `bundle config` line above) to keep the patch inside the
  project.
- A gem that `Gemfile.lock` takes from a git or path source (`gem "rack", git: "…"` or
  `path: "…"` in the Gemfile, a `GIT` or `PATH` section in the lock) is loaded from that checkout
  or directory, under either setting. A copy of a rubygems.org release of the gem in a gem home is
  not: `bundle install` leaves the old copy there when the Gemfile moves a gem to such a source
  (`bundle clean` removes it), and a shared gem home can hold another project's. `apply` leaves
  such a copy alone, and `apply --check` and `vex` don't count it. A patch is for the registry
  release, so the code the project runs from the fork or the directory is not patched.
- With a `path`, a copy of a gem version that `Gemfile.lock` no longer lists is not loaded
  either. When the lock moves a gem to another version, `bundle install` installs the new version
  and leaves the old copy in the path (`bundle clean` removes it), and Bundler loads the version
  the lock lists. `apply` leaves the old copy alone, and `apply --check` and `vex` don't count
  it. This applies when the lock lists the gem at other versions only. A copy stays a copy
  `apply` patches when the lock doesn't list the gem at all, when the lock has a merge conflict,
  and when another lock of the project lists the version (`gemfiles/*.gemfile.lock` from
  Appraisal, a `Gemfile.next.lock`, a nested project's `Gemfile.lock`, up to three directories
  down), because a run under that gemfile loads it. In a shared gem
  home every copy is still patched, as above.

An agent-mode scan, and `get` by package name or by advisory, select patches by the same rule. A
gem whose only copy is a registry release of a git or path gem, or the leftover copy of a
version the lock no longer lists, is not installed for this project: the scan doesn't report it,
a name finds no package, and an advisory skips that version as not installed. A gem that is only in a shared gem home is not installed for this project. If `Gemfile.lock` lists
it, the scan reports it as not installed yet and records nothing, as it does when no gem home
holds it. Otherwise the scan doesn't report it, a name finds no package, and an advisory skips
that version as not installed. (`get --save-only` only records a patch, so it still finds the gem
by name.)

On a fresh clone with a `path`, run `bundle install` before `apply`. Before it the path holds no
gem, so `apply` patches nothing and reports the gems `Gemfile.lock` lists as not installed (`0 of
1 targeted patch applied, 0 already patched, 1 not found on disk`), with exit 0. A recorded patch
for a gem that no lock lists and no gem home holds makes a run that matched nothing exit 1, as
for any package that is not installed.

Releases up to 5.1.0 patched a copy in a shared gem home under a `path` as well, and their scans
recorded patches for other projects' gems. When `Gemfile.lock` doesn't list the gem, `apply`
skips such a record with a warning that names the copy and the command to run (`1 not applicable`
in the summary, exit 0):

```
socket-patch rollback pkg:gem/rack@2.2.8
```

It removes the patch from the manifest and restores the copy if it still holds the patch. A copy
that doesn't hold it is left as it is, whatever it holds, since it is another project's. Another
project that patched the same copy with the same patch, with no `path` of its own, can't be told
apart: its copy is restored too, and its own `apply` patches it again. A project with no
`Gemfile.lock` can't tell `apply` that the gem is not its own, so there the record is reported
as not installed, like any other, and the same command removes it.

Earlier releases also patched the leftover registry copy of a gem the lock takes from a git or
path source, and reported the vulnerability fixed. `apply` skips such a record with a warning
that names the copy, the lock section and the same `socket-patch rollback <purl>` command (`1 not
applicable`, exit 0). The command restores the copy if it still holds the patch and removes the
patch from the manifest.

Releases up to 5.2.0 also patched the leftover copy of a gem version the lock no longer lists,
and `vex` attested the old version. `apply` skips such a record with a warning that names the
copy, the version the lock resolves and the same `socket-patch rollback <purl>` command (`1 not
applicable`, exit 0). `apply --check` calls the record stale and names that command too. Once
`bundle clean` has removed the copy, the record is an ordinary stale patch, and `scan --prune`
removes it.

A shared copy that such a release patched beside the project's own copy of the same gem stays
patched after the upgrade, and `apply` doesn't mention it. To restore it, run
`socket-patch rollback <purl> --preserve-state`, which restores both copies and keeps the patch
recorded, and then `socket-patch apply`, which patches the project's copy alone.

Once `vendor/bundle` holds the project's gems, `rollback` and `remove` look only there:
`rollback` then keeps the patch recorded and warns that the shared copy is still patched, naming
the command that restores it (`socket-patch rollback <purl> -g`). `apply --global` patches the
gems in the shared gem homes whatever the project's Bundler settings are.

## Ruby gems: vendored gems in a Docker build

A vendored gem is a `path:` gem: its `gem` line in the `Gemfile` and its entry in
`Gemfile.lock` name the directory `.socket/vendor/gem/<patch-uuid>/<gem>-<version>`, and
Bundler installs it from there. So `.socket/vendor/` has to be in place wherever
`bundle install` runs, beside the `Gemfile`.

The usual Dockerfile gem layer copies only `Gemfile` and `Gemfile.lock` and installs before
the rest of the project is copied (the Dockerfile `rails new` writes does this, to cache the
gems). After vendoring, that step fails with ``The path `…/.socket/vendor/gem/<patch-uuid>/<gem>-<version>`
does not exist``. Copy the vendored gems in the same step:

```dockerfile
COPY Gemfile Gemfile.lock ./
COPY .socket/vendor ./.socket/vendor
RUN bundle install
```

A vendored run says so in its next steps when the project root has a `Dockerfile` or
`Containerfile` whose stage runs `bundle install` after copying the `Gemfile` or its lock
(also as `Gemfile*`) and before copying the project (`COPY . .`), `.socket`, `.socket/vendor`
or `.socket/vendor/gem`. A stage built on an earlier stage of the file (`FROM base AS build`)
starts with what that stage copied. The check reads the instructions as written: it does not
expand build arguments, read `.dockerignore`, check where a copy of `.socket` puts it, judge
a `RUN` that has a bind mount or sets `BUNDLE_GEMFILE=`, or read
a Dockerfile in another directory or under another name. A `.dockerignore` that excludes
`.socket` breaks the build the same way, also when the whole project is copied first.

Hosted mode needs only the two files in that step (the patched gems come from the patch
registry), and agent mode changes neither file.

## Ruby gems: a gem library that builds its own gem

A gem library made with `bundle gem` lists the files of its gem with `git ls-files`, and
its gemspec rejects only a few paths (`bin/`, `Gemfile`, `.gitignore`):

```ruby
spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
  ls.readlines("\x0", chomp: true).reject do |f|
    (f == gemspec) ||
      f.start_with?(*%w[bin/ Gemfile .gitignore])
  end
end
```

So everything the project commits is packed into the gem. Once `.socket/vendor/` is
committed, `gem build`, `rake build` and `rake release` pack every vendored gem into the
library's own gem, the binaries of each platform build included, and say nothing about it.
The copies patch nothing for the gem's users (a `path:` in the library's Gemfile does not
travel with the gem), and a pushed gem can be yanked but not replaced. In agent mode the
same gemspec packs the committed `.socket/manifest.json`.

Leave the directory out of the gem before the next build:

```ruby
        f.start_with?(*%w[bin/ Gemfile .gitignore .socket/])
```

A vendored run that vendored a package, and an agent run that recorded a patch, say so in
their next steps when a `*.gemspec` in the project root leaves `files` as a `git ls-files`
of the whole repository (in backticks, `%x`, or the word list of an `IO.popen`), whatever
ecosystem the patch is for. The gemspec is read as text and never run. Only the statements
that start with the `files` attribute are read (`spec.files = …`, `spec.files += …`,
`spec.files.reject! { … }`), each as far as its indentation reaches, and the step is left
out when the check cannot tell:

- the gemspec names `.socket` as a path anywhere in its code (or the manifest's own
  directory, where `--manifest-path` moved it);
- the listing has a pathspec (`git ls-files -- lib`) or a shell pipe;
- the list is narrowed with `select`, `filter`, `grep`, `keep_if` or `&`, in that statement
  or a later one on `files`, or is replaced by a later `spec.files = …`;
- every dotfile is rejected (`f.start_with?(".")`, `%r{\A\.}`, `/^\./`);
- the listing is kept in a variable, or built in a file the gemspec loads.

A filter of another shape that happens to drop `.socket/` is not seen, and the step is then
printed for a gemspec that packs nothing of it. A gemspec in another directory is not read,
and an agent run whose manifest is in the project root or outside the project names no
directory, so it prints no such step.

Hosted mode adds nothing to the repository but the changes to `Gemfile` and `Gemfile.lock`,
which the template leaves out of the gem.

## Ruby gems: vendored gems and `.gitignore`

A vendored gem is only portable when git commits every file of its directory. Two kinds of
ignore rule can keep a file out: a rule of the project (GitHub's `Rails.gitignore` has
`.rspec`, which gems such as `rest-client` ship), and a `.gitignore` the gem ships inside
itself. The checkout that vendored the gem holds every file either way, so the loss shows
only in a fresh clone, where `vendor --check` and `vex` report `vendor_inventory_mismatch`.

Vendored mode therefore writes a `.gitignore` (`!*`) and a `.gitattributes` beside the gem,
in `.socket/vendor/gem/<patch-uuid>/`, so that the project's rules and filters do not apply
below it, and it empties each `.gitignore` the gem ships whose rules match a file of the gem
(`vendor_gem_gitignore_neutralized` names them). One that matches none of the gem's files,
such as a template the gem copies into new projects, and one the patch itself changes are
kept as they are. The vendor ledger records the copy as vendored. A rule that ignores `.socket/`, `.socket/vendor/` or the gem's directory as a whole
cannot be overridden from inside it: the gem is refused with `vendor_artifact_gitignored`
before anything is downloaded, and so is a gem with a file git would still leave out once
the copy is written.

A gem that an earlier release vendored has neither file. The next vendored run, or
`repair`, writes them; commit them with the rest of `.socket/vendor/`. The run names the two
files (`vendor_git_metadata_written`) and ends with that commit as its next step, as does a
run that downloads a copy again to restore files git left out of a clone. Such a copy also
keeps the gem's own `.gitignore` as shipped. When that still hides a file, the run that
writes the two files says so (`vendor_gem_copy_gitignored`); `git add -f` on the directory
it names commits the whole copy.

A `.gitattributes` the gem ships inside itself works the same way: for the files below it,
its rules win over the one written beside the gem. `solargraph` ships `*.rb text eol=lf`
together with `.rb` files that have CRLF line endings, so git would commit those files with
LF and every clone would hold other bytes than the vendor ledger records. Vendored mode
empties each such file whose rules turn a conversion on for a file of the gem
(`vendor_gem_gitattributes_neutralized` names them): `text` in any form but `-text`, a
`filter` with a value, a `working-tree-encoding` that is set (a bare one makes `git add`
fail), and `ident`. One that converts nothing (`merge=ours`, `eol` without `text`, a
pattern that matches no file of the gem) and one the patch itself changes are kept as they
are. Where git's answer depends on the checkout,
the rule counts as a conversion: letter case is ignored when a pattern is matched, as git
does on macOS and Windows.

A gem that 5.2.0 or earlier vendored keeps such a `.gitattributes` as shipped, and `repair`
restores it that way. Each vendored run over the copy says so
(`vendor_gem_copy_gitattributes`). To fix it, delete the directory the warning names, run
`socket-patch scan --mode vendored` again and commit the result: the copy is vendored afresh
with the file emptied.

## Ruby gems: gems vendored mode refuses

Vendored mode rewrites one top-level `gem` line to a `path:` source, and Bundler builds nothing
for a path-sourced gem. It refuses a gem that doesn't fit and changes nothing for it; the other
gems of the run are still vendored, and the run exits 1. These six refusals name another mode
that can patch the gem, or the change that lets vendored mode take it:

| Code | The gem | What the error offers |
|---|---|---|
| `gemfile_declaration_not_editable` ("is indented") | is declared inside a block: `group :test do`, `platforms … do`, a conditional. Every Rails Gemfile declares its development and test gems this way. | Move the declaration to the top level (for a plain `group` block the error spells the option that replaces it, `group: :test`), or patch the gem with `--mode hosted`, which edits a declaration where it is. Inside a `source`, `git`, `github` or `path` block hosted mode refuses the gem too, and the error names `--mode agent`. |
| `gemfile_declaration_not_editable` ("as a direct dependency") | is a direct dependency the Gemfile declares out of sight: in a gemspec (a gem library's development dependency), an `eval_gemfile`d file, a loop. | Declare it with one literal `gem "<name>"` line in the Gemfile (above `gemspec`, where the Gemfile has that directive), in place of any other `gem` call that declares it, or patch the gem with `--mode agent`. Hosted mode refuses a gem declared in those places too. |
| `gemfile_declaration_not_editable` ("development dependency") | is declared below the Gemfile's `gemspec` directive, and the gemspec declares a development dependency on it. Bundler 2.7 and later merge the two requirements, and then reject the lock of a `path:` gem under frozen or deployment mode. The gemspec is read as text, never run. Vendored mode refuses the gem when the gemspec's text declares the dependency, when a call in it may declare one on any gem (a loop), and when `Gemfile.lock` lists the gem with more requirements than the `gem` line states: that is how a dependency declared in a file the gemspec loads shows. A lock written before the `gem` line last changed can show the same, and the error then names `bundle lock`. Two cases are not seen, and a frozen install of the vendored pair then fails (`socket-patch vendor --revert` undoes it): a dependency declared outside the gemspec's text with the very requirement the `gem` line states, which leaves no trace in the lock, and a `gem` line whose requirement is not a string on that line (a constant followed by options), which is not compared with the lock. | Move the `gem "<name>"` line above `gemspec`: Bundler then keeps the line's own requirement, whatever the gemspec declares. Or patch the gem with `--mode hosted`. Where the Gemfile changed since the lock was written, run `bundle lock` and re-run. |
| `gemfile_declaration_not_editable` ("its last argument") | is declared with its options in a trailing hash: `gem "rack", "~> 3.1", { require: false }`, or `gem "rack", "~> 3.1", OPTS` where the last argument is a constant or a variable that `Gemfile.lock` does not show to be a version requirement. Bundler reads that hash as the declaration's options, and the rewrite would drop it. | Spell the options out as `key: value` arguments (`gem "rack", "~> 3.1", require: false`); where the last argument is a version requirement after all, write it as a string. Or patch the gem with `--mode agent`. Hosted mode refuses the same declaration. |
| `native_extensions_unsupported` | builds a native extension (puma, bootsnap). | `--mode hosted` or `--mode agent`. Both build the extension. Only `--mode agent` when the declaration picks the gem's source (a `source`, `git`, `github` or `path` block or option), which hosted mode refuses. |
| `platform_gem_unsupported` | is locked for the `ruby` platform alone while the installed copy is a precompiled platform build (`nokogiri-1.18.3-x86_64-linux-gnu`); or is locked as precompiled platform gems in a lock that also holds the gem's plain `nokogiri (1.18.10)` entry, or that a Bundler older than 2.3 wrote. A gem with a patch for each of its locked platform gems is refused once, under the patch of its ruby gem (under the patch of its first platform gem where the run has none for the ruby gem), and counts as one failed patch. | For the installed build, `--mode agent`. For the plain entry, the `bundle lock --remove-platform <platform>` that drops it; for the old lock, a re-lock with Bundler 2.3 or later (`bundle update --bundler`). A gem the lock pins only as platform gems is not refused: it is vendored when one fix has a patch for every platform the lock names, and skipped otherwise (`vendor_prebuilt_platform_pending`, the run does not fail), see [Ruby gems: native extensions](#ruby-gems-native-extensions). |

To patch one gem in another mode, name it: `socket-patch get <gem> --mode hosted`. A whole-project
`scan --mode hosted` leaves vendored gems as they are, but it moves the vendored patches of the
other ecosystems (npm, PyPI, Cargo, Go, Composer, Gradle) to hosted mode. Once a project holds
patches of two modes, a `scan` with no `--mode` stops and asks which mode to use, so pass `--mode`
on later runs.

A later `scan --mode vendored` doesn't refuse a gem again for its native extension or for its
declaration (`native_extensions_unsupported`, `gemfile_declaration_not_editable`) once it holds
the selected patch in hosted or agent mode: `Gemfile.lock` pins the patch hosted, or the manifest
records it for agent mode, and every installed copy of the gem holds it. It skips the gem with
`vendor_gem_patched_in_other_mode`, a line that says why vendored mode leaves the gem alone and
names the mode (`Skipping pkg:gem/json@2.9.1: json builds a native extension, which vendored mode
cannot vendor; it stays patched in hosted mode (patch <uuid>)`, or `Skipping pkg:gem/rake@13.4.2:
vendored mode cannot edit the Gemfile declaration of rake; it stays patched in hosted mode (patch
<uuid>)`), counts it as patched in the closing totals, and exits 0 when nothing else failed. The
hosted pin or the agent-mode patch stays exactly as it was. The gem is refused again, and the run
exits 1, when it holds no patch, when it holds a different one from the patch the scan selects
(after the patch service published a newer one, say), or when an installed copy doesn't hold the
patch yet (a hosted pin whose gem was not reinstalled). Patch the gem again in the mode it is in,
as the refusal says, and the next vendored scan skips it. The gem must be installed for the skip:
on a checkout with no copy of it (before `bundle install`), the scan refuses it as before. A
`--dry-run` doesn't read the installed copies: it still lists a hosted gem declared inside a block
as `would-refuse`.

## Ruby gems: bootsnap's load path cache

bootsnap keeps a list of the files of every directory on the load path in
`tmp/cache/bootsnap/load-path-cache`, and lists an installed gem once. An agent-mode patch
that adds a file to a gem (`socket-patch apply`, `scan --mode agent`) leaves that list
without the new file. bootsnap 1.17.0 and older then fail to boot the app outside
development mode, with `cannot load such file` for a file that is on disk. bootsnap 1.17.1
and later hand the `require` to Ruby and boot.

When the project's lock holds bootsnap 1.17.0 or older, an `apply` that adds a file to a
gem removes the load path cache: `tmp/cache/bootsnap/load-path-cache`, the same file under
`BOOTSNAP_CACHE_DIR` when the variable is set, and the `bootsnap-load-path-cache` that
releases before 1.5 wrote. bootsnap writes it again on the next boot. The compiled-code
caches beside it stay: they go by each file's mtime and size. The run reports a
`gem_bootsnap_cache_stale` warning that names what it removed.

A later `apply` does the same for a cache that is older than a file the patch added: one a
CI job restored after the patch, or one left by a release of socket-patch that did not
remove it. A cache bootsnap wrote after the patch lists the file and stays.

Hosted mode makes the same change when the scan replaces a gem Bundler had already installed
(see [Ruby gems: gems already installed](#ruby-gems-gems-already-installed)): the patched
build lands in the directory bootsnap listed. When that build adds a file, `scan --mode hosted`
removes the same cache files under the same rule and reports the same warning. A scan that
replaces no installed gem leaves the cache alone. Vendored mode loads the gem from a new
directory under `.socket/vendor/`, which bootsnap lists on the next boot.

A cache socket-patch cannot see is yours to delete: a directory the app passes to
`Bootsnap.setup(cache_dir:)`, a deploy's shared `tmp/cache` on another host. Moving bootsnap
to 1.17.1 or later removes the problem. A lock with bootsnap 1.17.1 or later, or without
bootsnap, is left alone, and so is a patch that only changes files. When the lock cannot be
read, a cache that is there is removed and reported the same way.

## Ruby gems: native extensions

Some gem fixes change only what a native extension is built from: its C sources
(`ext/**/*.c`, `*.h`, `extconf.rb`), or the files its build script reads (nokogiri builds its
vendored libxml2 from `patches/libxml2/*.patch`). Ruby never loads those files. It loads the
shared object RubyGems compiled when it installed the gem, or, for a precompiled platform gem
(`nokogiri-1.18.3-x86_64-linux-gnu`, the default install of nokogiri), the binary the gem ships.
How each mode gets the patched code running:

| Mode | What happens |
|---|---|
| Hosted | Bundler installs the patched `.gem` from the patch registry, and RubyGems compiles it like any registry gem. A gem the lock pins as precompiled platform gems (`x86_64-linux-gnu`) is installed from the patched platform gem the registry serves for that platform, with nothing to compile; it is skipped with `redirect_gem_platform_unsupported` only while no one fix has a patch for every locked platform. |
| Vendored | A gem `Gemfile.lock` pins as precompiled platform gems (one entry per platform, such as `nokogiri (1.18.10-x86_64-linux-gnu)`) is vendored from the patched platform gems of one fix. Each platform gem has a patch of its own, built from the patch of the ruby gem, and the vendored directory (named after that patch, so it does not move when the lock's platforms change; where that patch is not available to the run, after the patch of the first locked platform, and a gem already vendored stays in the directory it has while the lock still names that platform; once it does not, the next run moves the gem to the directory of the patch it is then vendored through, and removes the old directory and its ledger entry) holds each of them unpacked (`<name>-<version>/<platform>/`), so Bundler loads the one for the platform it runs on and builds nothing. The vendor ledger records each platform's tree with its own patch UUID and the checksums of the gem and gemspec it came from, `--json` reports one event per platform gem under its own patch (the summary lines count the gem as one package), and `vex` attests each platform gem by its own patch. A platform's patch that was not built from another patch (a fix in the code only that platform's gem holds, such as a JRuby gem's jar) is a fix by itself, and is vendored when the lock names that one platform. Every platform in the lock needs a patch of that fix. While one of them has none the gem is skipped with `vendor_prebuilt_platform_pending`, which names each such platform and why (no patch on offer, a patched gem that is still being built, a patch of another fix): the run does not fail, nothing is written, a patch that is already vendored stays in place, and a later run vendors the gem once every platform has one. A gem that is already vendored this way and whose platforms no longer all have a patch is kept as committed (`vendor_gem_builds_kept`) while its trees still match the ledger. A lock that also holds the plain `nokogiri (1.18.10)` entry of the `ruby` platform is refused with `platform_gem_unsupported`, and so is a lock written by a Bundler older than 2.3 (its `BUNDLED WITH`), the oldest version the layout is verified on. The vendored directory carries its own `.gitignore` and `.gitattributes`, so a project rule such as `*.so` or a Git LFS filter does not keep the prebuilt binaries out of the commit or change their bytes. Bundler cannot add a platform the vendored directory has no gem for: to add one later, revert the gem (`vendor --revert`), run `bundle lock --add-platform <platform>` and vendor again, which puts the gem back in the same directory (in the directory of the first locked platform's patch, which the new platform can be, where the ruby gem's patch is not available to the run). A gem with a native extension that is locked for the `ruby` platform alone is refused (`native_extensions_unsupported`, or `platform_gem_unsupported` when the installed copy is a precompiled one): Bundler builds no extensions for path-sourced gems. Use hosted or agent mode for that gem. |
| Agent (`apply`) | The extension is rebuilt from the gem's source archive with the patch laid over it, using RubyGems' builder and the Ruby that owns the install, and the build is put where Ruby loads it: the extension directory of a gem RubyGems built, the prebuilt binary of a precompiled gem. A patch made for the installed platform gem itself (`?platform=x86_64-linux-gnu`) that brings its compiled binaries, one for every Ruby the gem ships one for, is written as it is, with no build: the copy then holds the files of the patched platform gem. |

`apply` takes the source gem (`<name>-<version>.gem`) from the gem home's `cache/` directory,
where RubyGems and Bundler keep it for a gem they built. For a precompiled gem, or a pruned cache,
it downloads the archive from rubygems.org and checks it against the sha256 the registry's index
records. Your `Gemfile.lock` never chooses where the archive comes from; a gem it resolves from
another source (a private gem server, a git source) is not downloaded. Before anything of the
archive is built, `apply` checks that it is the installed gem's own source: every file the two
share must be identical. With no usable archive (`--offline` and nothing cached, a private gem),
or when the build from it fails, a gem RubyGems built is rebuilt from its installed tree instead,
as in 5.1.0, and a precompiled gem is refused with `native_extensions_unsupported`: run `apply`
once with network access, or put the source gem in that `cache/` directory. If you install from a
mirror of rubygems.org, set `SOCKET_RUBYGEMS_URL` to it. The mirror must be reached over `https`
(plain `http` is accepted only for a mirror on the same machine, such as `http://localhost:9292`,
and such a request never goes through a proxy): the gem's build scripts run, so its archive and
checksum are not fetched over a connection someone else could rewrite. Credentials in the URL
are never printed.

JRuby is different. It installs a gem's `java` build (`nokogiri-1.18.10-java`), which runs jars
and has no C extension, so `apply` builds nothing there and needs no compiler. (A `java` gem that
does compile something when it is installed, such as jruby-launcher, is rebuilt like any other
gem with an extension.) Patches are written for the gem's `ruby` build, and on JRuby `apply`
takes from such a patch what is part of the `java` build:

- A file the patch changes is updated when the installed gem has it: the gem's Ruby code, and
  also a C source the `java` gem ships, though nothing on JRuby compiles it.
- A file that only a C build reads is skipped when the installed gem doesn't have it: a C
  source or build file, or anything under `ext/`, `patches/` or `ports/`. So is a new file of
  that kind, such as a new C source or a new `patches/libxml2/*.patch`.
- Every other file the patch changes must be there. A Ruby file that is missing from the
  installed gem is an error, as it is in any other gem: `apply` fails and changes nothing.

The patch then counts as applied: `apply --check` reports it in sync, `vex` attests it, and
`rollback` restores the files `apply` changed. When no file of a patch is part of the `java`
build (a patch to the libxml2 that nokogiri packs for its C extension), the vulnerable code is not
in that build at all. `apply` exits 0, changes nothing and prints a note saying so (a `skipped`
event with `not_in_platform_build` under `--json`). Nothing was patched, so `vex` says what is
true instead: the vulnerability is `not_affected` with the justification
`vulnerable_code_not_present`. `rollback` reports that there was nothing to restore.

The one exception is a patch that changes what the gem's jars are built from (a Java, Kotlin or
Scala source, or a Maven, Ant or Gradle build file) and doesn't bring the rebuilt jars. `apply`
can't rebuild a jar, so that patch is incomplete: `apply` writes the patch's files, leaves them
written, and exits 1 with an error that says the jars are not the patch's
(`native_extension_not_rebuilt`). Neither `apply --check` nor `vex` reports the gem as patched.
A patch that replaces a jar itself is different: the patched jar is what JRuby loads, so the
patch is applied and attested like any other, along with any source it changes beside the jar.

A patch written for the `java` build itself (its purl carries `?platform=java`) is applied whole,
like a patch for any other gem: every file it changes must be in the installed gem. When the
manifest has both that patch and the one for the gem's `ruby` build, only the `java` one belongs
to a JRuby install. `apply` doesn't apply the other one there, and `apply --check`, `vex` and
`rollback` don't look for it there either.

A gem that builds a library into its own directory and loads it from there (an FFI gem such as
scrypt or argon2, a Rakefile build such as digest-crc) is always rebuilt from its installed tree.
The libraries the gem's build makes there are removed first, as a fresh install has none of them,
so a build script that would take an existing library for current compiles the patched source.
The files the gem ships that its first build used up are put back from the source gem for the
build, so a build script that can only run once (argon2's renames a file it ships) runs again;
those the build leaves untouched are removed again afterwards. When `apply` has no source gem to
compare with, it can do neither: a build script that needs a file that is gone fails, and a build
that exits without changing any compiled code is not taken for one. Either way the package fails
with `native_extension_build_failed` instead of being reported as patched, and the gem is left as
it was.

Ruby files are never build inputs outside `ext/` and a build script's directory: a patch that only
changes `.rb` or `.rbs` files needs no compiler, wherever the gem keeps them.

A rebuild is only taken for a build of the patch when it read at least one of the files the
patch changes and left compiled code. How a gem builds depends on its configuration: nokogiri
installed with `--use-system-libraries` links the operating system's libxml2 and never opens the
copy it packs, so a patch that only adds a fix to that packed copy changes nothing there. A gem
whose build script downloads the binary it runs (passenger's agent) compiles nothing at all.
The patch is then incomplete, and `apply` says so instead of reporting a patch that is in no
compiled code. It writes the patch's files, leaves the compiled code as it was installed, and
exits 1 with `Error: Patch of <package> is incomplete: …` (`native_extension_not_rebuilt`):

- The patch's files stay written: its Ruby files are in effect, and a source the gem compiles
  later on its own is the patched one. Nothing is rolled back for you; `rollback` undoes it.
- `apply --check` reports the package as not in sync, and `vex` does not attest the patch.
- A gem installed in more than one place counts as patched only when no copy is incomplete.
- On a system-libraries install the library is the operating system's package, and updating
  that package is what fixes it.
- `scan --mode agent` and `get` exit 1 for such a patch as well, and keep it recorded.

A patch to the gem's own C sources is rebuilt as usual. On Linux the check asks the kernel which
files the build opened. Elsewhere it needs a filesystem that records file reads; on one that
does not (a `noatime` mount, Windows by default) the build is taken as it is.

A build can take many minutes. `apply` prints a line to stderr when one starts and another when
it ends (not under `--json` or `--silent`).

A gem RubyGems compiled is rebuilt with the build arguments RubyGems recorded when it was
installed. A precompiled gem is rebuilt with none: arguments Bundler recorded for it (a
`build.nokogiri --use-system-libraries` setting kept from before nokogiri shipped precompiled
gems) were never used to build it, and following them would replace the libraries the gem ships.

The build happens in a stage directory inside the gem home (`.socket-patch-build/`), which is
removed afterwards. A gem the build needs that the install lacks (a precompiled nokogiri has no
`mini_portile2`) is installed into that stage, never into your gem home. The installed gem is not
touched until the build has finished.

An agent-mode rebuild needs a compiler toolchain and the Ruby headers (`ruby-dev` /
`ruby-devel` on Linux distributions, the Xcode command line tools on macOS), the same
requirements as `gem install` for the ruby-platform gem. It takes as long as that install: about
a minute for nokogiri. A precompiled gem (`pg`, `nokogiri`, `ffi` and most others install that way)
was never built on your machine, so its rebuild is the first time the gem's own build dependencies
are needed: the libraries and headers it compiles against (`libpq-dev` for `pg`), which `bundle
install` did without. When the build fails, the installed gem is left as it was and the package
fails with `native_extension_build_failed`, showing the tail of the build output: the lines that
say what failed, without mkmf's list of configuration options or its pointer to an `mkmf.log`,
which is removed with the failed build. When it can't
rebuild at all (a Bundler git checkout, no matching Ruby, no source gem for a precompiled gem),
nothing is written and the package fails with `native_extensions_unsupported`.

The rebuild runs the gem's own build scripts (`extconf.rb`, `make`), as `gem install` did, and
only after the patch's files verified against the installed gem and against the source gem.
Nothing of the gem is run before that: `apply --dry-run` starts no Ruby, downloads nothing, and
reports that a rebuild is pending. Ruby and the build run without the Socket token in their
environment.

A tool that compiles the extension itself after `apply` (as the patches evaluation harness does)
passes `--no-gem-native-rebuild` (or `SOCKET_NO_GEM_NATIVE_REBUILD=1`): the sources are written
without a rebuild, with a `native_extension_not_rebuilt` warning, and `vex` does not attest them.

`apply` keeps the original compiled code in `.socket-patch-native-orig/` inside the gem
directory (the install-time build, a precompiled gem's prebuilt binary, and every file a rebuild
in the installed tree replaced there), so `rollback`
restores it byte for byte without recompiling, and records what it built in
`.socket-patch-native-build.json`. `vex` attests the patch only while that record matches the
installed binary: after `gem pristine` or a reinstall, run `apply` again.

A patch made for a platform gem is that build's own: the manifest of a scan on a Mac holds the
record of the `arm64-darwin` gem, and a Linux runner installs `x86_64-linux-gnu`. `apply` takes
such a record for another build's copy only when the copy holds every file it replaces and the
record brings no binary of its own build, so one build's compiled code is never written into
another's copy. With no record for the installed build, `apply` leaves the gem as it is, exits 1
and says which build is installed and which builds the manifest has a patch for. When developers
and CI install different builds, write the manifest with
`socket-patch scan --mode agent --all-releases`: it records the patch of every build that has
one, and each machine applies its own.

If a platform patch becomes available after a rebuild from source, the next `apply` with
both records switches to the verified platform patch. It undoes the source-only changes
and restores the original prebuild before installing the new binary. A local edit to that
binary blocks the switch. A rollback of both records restores the original install.

A precompiled gem ships one binary for each Ruby version it supports, and `apply` rebuilds the one
for the Ruby it runs with, the way `gem install` builds a gem for the Ruby that installs it.
`vex` attests the patch from then on. If a second Ruby version uses the same gem home, run
`apply` with that Ruby as well: it rebuilds that version's binary beside the first, and
`rollback` restores both.

Interrupting `apply` during a rebuild (Ctrl-C, a cancelled CI job) stops the build with it. A
build from the source gem had not touched the installed gem yet, so the gem is as it was; the
stage directory it leaves is removed by the next `apply` or `rollback`. A rebuild from the
installed tree leaves the gem with its patched sources and no finished extension until Socket
Patch runs again: `apply` puts the previous build back and completes the rebuild, and `rollback`
restores the original sources and build.

## Bazel workspaces: RubyGems

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

rules_ruby's `ruby.bundle_fetch` tag (in `MODULE.bazel`) downloads every gem of its
`gemfile_lock` with Bazel's downloader. Its `gem_checksums` names a sha256 per gem, under
`<name>-<version>` (the words of the gem's line in the lock, so `<version>-<platform>` for a
platform build), and Bazel holds a gem the dict names to it. The lock's `CHECKSUMS` section is
Bundler's: it holds the downloaded files to it afterwards, in the `bundle install` step of the
build. A build of such a hub prints the dict to add, so many workspaces have one that names
every gem.

Hosted mode points a gem at the patch registry in `Gemfile` and `Gemfile.lock` and records the
sha256 of the patched gem in `CHECKSUMS`. It does not edit `MODULE.bazel`. An entry that still
holds the sha256 of the upstream gem then fails the next build: Bazel takes the upstream gem
from its repository cache and Bundler refuses it (`Bundler found mismatched checksums`), or,
with an empty cache, Bazel refuses the patched gem (`Checksum was ... but wanted ...`). Where
the lock has no `CHECKSUMS` section the build can also pass, on the upstream gem.

So `scan --mode hosted` and `get --mode hosted` read the calls, and write nothing for a gem
that a call which may read the project's lock holds to another sha256 than the patched gem
has: no `source:` option, no change to the lock. The gem is `skipped` (`redirect_unconfirmed`),
the run exits 0 as for any other gem hosted mode does not pin, the other gems of the run are
rewritten, and one warning per gem (`redirect_bazel_gem_checksums_pinned`) names the call by
its file and line, the entry, and the way on; where more than one call holds the gem, it
names the others too:

- **Change the entry** to the sha256 the warning gives, which is the one of the patched gem,
  and run the command again. It then rewrites the two files, and the next build takes the
  patched gem, which Bazel holds to that sha256.
- **Or delete the gem from the dict**, where the lock has a `CHECKSUMS` section: Bundler then
  holds the gem to the sha256 of that section, as in a workspace without `gem_checksums`. The
  warning does not offer this for a lock without the section, where nothing would hold the
  gem to a sha256.

A test does both on Bazel 9.3.2, 8.8.2 and 7.7.2 with rules_ruby 1.0.0-rc2. The build after
either changes no file of the checkout: a `MODULE.bazel.lock` that is there stays as it is.

socket-patch never edits the call, in `rollback` and `remove` either. After one of them an
entry you changed still holds the sha256 of the patched gem, and the build fails on it until
the old value is back (the known problem above). A gem you deleted from the dict needs nothing.
With `--vex`, a run that leaves its only gem as it is has nothing to attest and exits 1
(`manifest_not_found`), like any run that pins nothing.

What is read, and what is not:

- **Read from the checkout:** the root `MODULE.bazel` and the files it includes, under
  whatever name the file gives the `ruby` extension of `rules_ruby`. Nothing is evaluated and
  no Bazel is run.
- **Nothing changes** for a project in no Bazel workspace (the rule is under
  [Bazel workspaces: `.bazelignore`](#bazel-workspaces-bazelignore)), for one whose lock no
  call may read, beside a call without `gem_checksums`, and for a gem that the dict does not
  name or holds to the sha256 of the patched gem already, in upper or lower case, or to an
  empty string, for which rules_ruby gives Bazel no sha256. The Bundler pair is the one
  hosted mode rewrites: `gems.locked` where the project has a `gems.rb`.
- **A call that is not written out stands against the gem all the same**, because a build
  that fails outranks a patch that is missed and explained. That is a call in a comprehension
  or a condition, which may run; one whose `gemfile_lock` is not a label in a plain string,
  which may be this lock; and a `gem_checksums` that is a constant, an expression or a `**`
  argument, which may name the gem. For the last the warning says to write the dict out in
  the call. Two shapes built the patched gem before and are left alone now: a constant
  that does not name the gem, and a second call on the same lock that holds the gem while
  the targets you build use the hub of the call without the entry. Every call that may read
  the lock counts, whichever hub your targets use.
- **A part of `MODULE.bazel` that socket-patch cannot read** (an `include` it cannot follow,
  a `bazel_dep` whose name is an expression) can hide a call and changes nothing else. The
  calls that are read decide, and where none of them may read the lock hosted mode writes as
  it does without Bazel. Withholding there instead would take hosted mode from every gem of
  such a workspace, also where no rules_ruby hub reads the lock.
- **`rb_bundle_fetch` in a `WORKSPACE` file** (`WORKSPACE.bzlmod`, `WORKSPACE.bazel`) counts
  like the tag unless a `ruby.bundle_fetch` of the module files names the lock in a plain
  string. Bazel 7 reads that file, Bazel 8 when it is told to and Bazel 9 never, and
  socket-patch does not know which Bazel runs, so the call counts on each. In that file the
  name that `workspace(name = "shop")` gives is the main repository, so
  `@shop//:Gemfile.lock` is the root's lock, and under a name that is not written out any
  repository may be. Beside a tag that names the lock the file is taken for a leftover of a
  migration and not looked at. No test builds such a hub; the failing build was measured by
  hand on Bazel 7.7.2 with rules_ruby 0.21.1.
- **Not seen:** a call of another Bazel module; a macro of a `.bzl` file that makes the call;
  `rb_bundle_fetch` loaded under another name; an `rb_bundle_fetch` of the `WORKSPACE` file
  beside a tag that names the lock, where Bazel 7 reads both and your targets use the hub of
  that file; a label that spells the lock's name in another case; and what the command line
  or an rc file tells Bazel. Hosted mode writes in each as it does without Bazel.
- **Not covered:** a project below the root of a workspace that is in no git checkout, or
  that is a git checkout of its own (a submodule), because a workspace is looked for only up
  to the root of the project's checkout; and a project whose directory the call names
  through a symbolic link, because the lock is compared by the path the directory really
  has. And the in-memory engine (a Socket-opened pull request) reads the calls only where
  the project's directory is the Bazel root, and only from workspace files that are files of
  the repository themselves: for a project below the root it is not given the files of the
  workspace, and a `MODULE.bazel` or `WORKSPACE` that is a symbolic link is not read.
- A pin that an earlier release wrote beside such an entry stays in the two files, and the
  build keeps failing on it, or keeps the upstream gem. The scan now names the entry in a
  warning that says the pin is left as it is, and still counts the gem as hosted, because
  the pin is in the lock; `--vex` attests it for the same reason, which is not true of that
  build. Change the entry and run the scan again, or take the pin out with
  `socket-patch rollback pkg:gem/<name>@<version>`, as the warning says (a bare `rollback`
  would unwind every patch of the project).

## Bazel workspaces: VEX

*Experimental: see [Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported).*

`vex` and `--vex` read what socket-patch wrote and what the project's own package manager
installed. In a Bazel workspace (the Bazel root of the section on `.bazelignore` above) they
also read `MODULE.bazel` and the files it includes, for the calls of six rulesets that hand
a lock to Bazel:

| Call | Files it names |
|---|---|
| aspect_rules_js `npm.npm_translate_lock` | `pnpm_lock` |
| rules_python `pip.parse` | `requirements_lock`, `requirements_by_platform`, `requirements_darwin`, `requirements_linux`, `requirements_windows` |
| rules_ruby `ruby.bundle_fetch` | `gemfile_lock`, `gemfile` |
| rules_rust `crate.from_cargo` | `cargo_lockfile` |
| rules_csharp `nuget.from_lock` | `packages_lock_json` |
| rules_jvm_external `maven.install` | `lock_file` |

Each of them builds a package from what those files name, in a repository of Bazel's own,
and never from `node_modules`, a virtualenv, a gem home, a cargo home or NuGet's packages
folder. A rules_jvm_external hub takes a jar from the Maven local repository only when its
lock has `m2local` and lists the jar under no repository, and then at the lock's sha256
too, so not the jar as agent mode patched it. So three kinds of patch are in no build of
Bazel's, and the document says of their package that it is `affected`, not that it is
patched:

- **A patch in the installed copy** (agent mode) of an npm, PyPI, RubyGems, Cargo or NuGet
  package, when such a call names the project's own lock and that lock lists the package at
  that version without naming the patch. The project's own lock is the one in the project's
  directory, or the lock of a pnpm workspace above it that names that directory among its
  `importers`. For NuGet it is a `packages.lock.json` below that directory as well: a NuGet
  project is every project file below the directory the command runs in, each with a lock
  beside it. Of a `Cargo.lock` the crates of a registry count, which are the ones the hub
  has Bazel download. A `packages.lock.json` never names a patch (a hosted pin there is a
  hash), and rules_csharp makes one hub of all its `nuget.from_lock` calls: the sources of
  the last call that has any serve every package, and the first lock that names a package
  pins it. So the `nuget_config` of every such call is searched for the patch as well: where
  one names it, the hub may build the patched package through the pin of another project,
  and the statement stays `not_affected`. The locks are read one call at a time, and the
  `feeds` and `local_package_dirs` of a call are not read.
  Measured on Bazel 9.3.2, 8.8.2 and 7.7.2 for rules_js 3.6.0, for rules_rust 0.75.0 and
  0.56.0 and for rules_csharp 0.5.0: the build prints the unpatched package before
  `scan --mode agent` and after it; for rules_rust and rules_csharp also on a second machine
  that has built nothing and has the patched cargo home or NuGet folder.
- **A patch of a Maven artifact, in any mode**, when a pinned hub (the `maven.install` tags
  of one name, with a `lock_file`) fetches the plain jar of that artifact at that version,
  and the block that hosted and vendored mode keep in the root `MODULE.bazel` holds no
  entry of that patch for the jar. The patch is then in an installed jar (agent mode), in a
  pin of a `pom.xml` or a Gradle file (hosted mode) or in a copy vendored for such a build,
  and in none of them for Bazel: the lock of a hub is no project's own, and no `pom.xml` or
  Gradle file decides what a hub fetches. So the statement is the same from every project
  of the workspace, whichever build tool installed the jar and whichever mode holds the
  patch, and it is still the statement after a hosted or vendored command that wrote no
  entry for the hub (the `maven_bazel_*` warnings).
  The hubs are read as [Bazel workspaces: Maven](#bazel-workspaces-maven) says, and the
  statement is about the hub that fetches the jar, whatever is not known of another one:
  beside a second hub without a `lock_file`, another hub's lock that cannot be read or a
  `maven_install` of a `WORKSPACE` file, it is `affected`, as `apply` warns
  `maven_bazel_hub_unpatched` there. It stays `not_affected` where that hub itself is in
  doubt: its tags or its lock cannot be read, a `maven.override` names the artifact, or the
  block was changed by hand and still overrides a repository, so that it may hold an entry
  (what is left of a block that overrides nothing holds none: the statement is `affected`,
  and says that no mode writes to that block). It stays so too where the checkout does
  not say that Bazel reads `MODULE.bazel` as it stands: `.bazeliskrc` or `.bazelversion`
  names a Bazel before 7.0; neither names a release while a `WORKSPACE` file defines a
  repository; or an rc file of the checkout names `enable_bzlmod` other than switched on
  (while the checkout names no Bazel 9 or later) or `--ignore_dev_dependency` without
  switching it off, or cannot be read. Such an option counts on whatever line, so it may
  hold for one `--config` alone, and where it holds the hub, like an entry of the block,
  may be out of the build: neither is certain.
  The entry of another patch for the same jar is not this patch's: the statement is
  `affected`, and names that entry.
  Nor is the entry of the patch itself in the build of a hub whose `use_extension` is an
  isolated one (`isolate = True`). The block overrides a repository of the extension's
  shared usage, which reaches no hub of an isolated one: the build passes and takes the
  jar of the hub's lock (measured on Bazel 9.3.2, for a hub that became isolated after the
  hosted command; Bazel takes `isolate` only under
  `--experimental_isolated_extension_usages`). So the statement is `affected` for that
  hub, also where another hub takes the entry, and says that the entry does not reach it.
  Where the `use_extension` of a hub cannot be read (an `isolate` that is neither `True`
  nor `False`, a label that is no plain string) it may be a shared one. That the entry
  does not reach it is not certain, so the entry keeps its `not_affected`.
  A jar that a hub takes from the Maven local repository under `m2local` counts as fetched:
  the hub holds that file to the lock's sha256, which the patched jar does not have (read
  from the ruleset's source at 7.2 and 6.5; no test builds it). The sha256 of the lock is
  not compared with the patch: a lock that pins the very bytes of the patched jar would
  still read as `affected`.
  Measured on Bazel 9.3.2 and 7.7.2 for rules_jvm_external 7.2 and 6.5, with a lock that
  lists the jar under a repository: the build prints the upstream jar before
  `scan --mode agent` and after it.
- **A PyPI patch committed under `.socket/vendor`** (vendored mode), when such a call names
  the file that points at the copy. rules_python 2.5.0-rc4 takes the path of the line for
  the name of a project, and the build of everything the hub serves fails (same three
  releases). A vendored npm tarball is built by rules_js, a vendored crate by rules_rust and
  a vendored NuGet package by rules_csharp, through the block that vendored mode keeps in
  `MODULE.bazel`, and each keeps its statement. `vex` does not read that block: a vendored
  NuGet package keeps its statement without it too (the list at the end of this section).
  So does a vendored gem, for another reason. A gem committed as its archive for the hub
  ([Bazel workspaces: RubyGems vendored mode](#bazel-workspaces-rubygems-vendored-mode)) is
  built by rules_ruby. One vendored by its path is built only when the call lists every
  file of the copy among its `srcs`, which is not read, so nothing is said of it.
  Vendored mode declines a PyPI package by default where the hub reads the file
  ([Bazel workspaces: PyPI and RubyGems vendored mode](#bazel-workspaces-pypi-and-rubygems-vendored-mode))
  and writes the path of a gem only with `--allow-vendored-in-bazel`, so these are the
  states of a project vendored with that switch or by an earlier release. A wheel that
  vendored mode committed as a
  [download cache](#bazel-workspaces-pypi-vendored-mode-as-a-download-cache) is not such a
  copy: the file the hub reads names it by its URL and sha256, as a hosted pin does, and the
  package keeps its `not_affected` statement.

Each advisory of such a patch gets a statement of the package's own with the status
`affected`. It names that package alone under the product (and as a product of its own), and its `action_statement` says
what Bazel builds the package from and what to run so that the build holds the patch. It
has no `justification` and no `impact_statement`. Packages that share an advisory are not
merged into one such statement, so each action statement is about one package; the
`not_affected` statement of the advisory, for the packages that are patched, comes first:

```json
{
  "vulnerability": { "name": "GHSA-xxxx-xxxx-xxxx", "aliases": ["CVE-2024-0001"] },
  "timestamp": "2026-11-19T15:14:47Z",
  "products": [
    { "@id": "pkg:npm/shop@1.0.0", "subcomponents": [{ "@id": "pkg:npm/left-pad@1.3.0" }] },
    { "@id": "pkg:npm/left-pad@1.3.0" }
  ],
  "status": "affected",
  "action_statement": "Bazel builds this package from pnpm-lock.yaml (`npm.npm_translate_lock`, MODULE.bazel:6), which does not name Socket patch 7a11e000-...: the patch is only in the installed copy. Run `socket-patch scan --mode hosted` in the directory of that lock to pin the patch there. If what you ship is the installed tree and not what Bazel builds, pass `--no-bazel` (`--vex-no-bazel` on scan, apply and vendor)."
}
```

The last sentence is for a repository that ships the installed tree (see `--no-bazel` below).
For a vendored PyPI package the action statement does not have it, since the installed tree is
not the patched one there either:

```
Bazel builds no package from the line of requirements.txt that points at the copy of Socket patch 7a11e000-... under .socket/vendor (`pip.parse`, MODULE.bazel:15): the build fails, or takes the registry's package. Run `socket-patch vendor --revert`, then `socket-patch scan --mode hosted`.
```

Both ways out are tested on real Bazel: after the hosted scan the build prints the patched
package and the document says `not_affected`.

For a crate and a NuGet package the action statement names what hosted mode needs of the
call, and for a crate vendored mode as well, which rules_rust builds from the committed copy:

```
Run `socket-patch scan --mode hosted` in the directory of that lock to pin the patch there (the call has to name the project's cargo config, `cargo_config`), or `socket-patch scan --mode vendored` to commit a patched copy of the crate.
Run `socket-patch scan --mode hosted` in the directory of that lock to pin the patch there (the call has to name the project's nuget.config, `nuget_config`).
```

A test without Bazel runs each of those scans after agent mode, and the document then says
`not_affected`; the patched build after a hosted or a vendored scan is tested on real Bazel
from a checkout that agent mode has not touched.

For a Maven artifact the statement is one for every mode, so it says where the patch is and
what a repository beside the hub ships in words that hold for each:

```
Bazel builds this package from maven_install.json (`maven.install`, MODULE.bazel:22), which does not name Socket patch 7a11e000-...: the patch is only in what Maven or Gradle builds from. Run `socket-patch get pkg:maven/<group>/<artifact>@<version> --mode hosted` at the Bazel root to patch the hub, or with `--mode vendored` to commit the patched jar. If what you ship is what Maven or Gradle builds and not what Bazel builds, pass `--no-bazel` (`--vex-no-bazel` on scan, apply and vendor).
```

The command is the one of the two modes that patch a pinned hub. It runs at the Bazel root,
where the patch of a hub is written, and it names the package by its group, artifact and
version alone: nothing of what a purl can carry after them (`?type=jar`), which a shell
would read.

That command writes its entry only where it can show from the checkout that the entry
works: Bazel 7.4.0 or later, a known release of the ruleset, a jar that a repository of the
lock lists, a hub on a `use_extension` that is not isolated, no hub of the workspace that
was not read (the table of codes in [Bazel workspaces: Maven](#bazel-workspaces-maven)).
The statement is written by the same reader, so where the command would decline it names no
command. It says why, with the code and the reason of the warning that the command would
give:

```
Hosted and vendored mode write no entry for this hub (`maven_bazel_release`): the checkout names Bazel 7.3.0 (`.bazeliskrc` or `.bazelversion`), and an entry needs `override_repo`, which Bazel has from 7.4.0.
```

The reasons are those of vendored mode. Where only the hosted command declines, because an
rc file names an option about downloads (`maven_bazel_download`), the statement names the
command, which writes the entry with `--mode vendored`. When the block holds the entry of
another patch for the jar, the statement says so first, in the words of that warning
("MODULE.bazel holds the entry of patch <id> for this jar, and where the block is in effect
the Bazel build takes that patch's jar"); the command puts its entry in that one's place.
When it holds the entry of the patch itself and the hub is on an isolated `use_extension`,
the statement says first that "the entry that MODULE.bazel holds for this patch does not
reach this hub", and then why no mode writes one that does (`maven_bazel_unreadable`).

A command that declines still pins or vendors the patch for a `pom.xml` or a Gradle build
beside the hub, and exits 0. The next document says `affected` all the same: the patch is
judged against the hub whichever mode holds it.

A test without Bazel runs each of the two after agent mode. Where the command writes its
entry it gives no such warning, and `vex` then says `not_affected`. In a checkout that names
Bazel 7.3.0, and beside a second hub without a lock, the documents of agent mode name the
code and the reason in the place of the command, the command gives that warning, and `vex`
says `affected` after it in the same words. The hosted command is run on real Bazel after
agent mode as well: the build prints the patched jar.

A run tells a person the same in a warning (`vex_bazel_not_in_build`, one per package):

```
Warning: pkg:npm/left-pad@1.3.0: the VEX document says affected. Bazel builds this package from pnpm-lock.yaml (`npm.npm_translate_lock`, MODULE.bazel:6), which does not name Socket patch 7a11e000-...: the patch is only in the installed copy. Run `socket-patch scan --mode hosted` in the directory of that lock to pin the patch there. If what you ship is the installed tree and not what Bazel builds, pass `--no-bazel` (`--vex-no-bazel` on scan, apply and vendor).
```

Nothing is left out of the document for this reason, so the document is always written:
`vex` exits 0 with it, also when every statement says `affected`, and `scan --vex`,
`apply --vex` and `vendor --vex` write it and keep their exit code. No run reports such a
package as patched. `vex --json` reports each `affected` statement as a `skipped` event with
`errorCode: "vex_bazel_not_in_build"` and `details.status: "affected"`, beside the
`verified` events of the `not_affected` ones. `summary.verified` counts only those, and the
envelope's `status` is `partialFailure`, as for every run that leaves a patch unattested. A
command run with `--vex` keeps its own status, and the `vex` object of its envelope says
how many statements were written (`statements`) and how many of them say `affected`
(`affected`, left out when none does), with the warning in `vex.warnings`. The line a
person reads counts them too: `Wrote OpenVEX document with 2 statements (1 affected) to
out.json`. `--no-verify` changes none of this.

When a hub reads the project's own lock, the document describes what Bazel builds from that
lock. A repository that ships what its package manager installed (a container image built
with `pnpm install` and `socket-patch apply`, say) and keeps the hub for something else, such
as its tests, says so with `--no-bazel` on `vex`, with `--vex-no-bazel` on `scan`, `apply` and
`vendor`, or with `SOCKET_VEX_NO_BAZEL=1` in the environment. The Bazel workspace is then not
read for the document: it describes the installed tree, and it, the warnings about it, the
exit code and every line that `vex` prints are those of the same checkout without its Bazel
files. The option is about the document alone. What `scan`, `apply` and `vendor` themselves
do and say in a Bazel workspace stays: an agent run beside a pinned rules_jvm_external hub
still warns `maven_bazel_hub_unpatched`. The option changes nothing outside a Bazel
workspace.

Nothing changes where the files do not show such a call: outside a Bazel workspace, in a
`--global` run, for a hosted pin (but a Maven one, above), for a project whose own lock no
call names, and wherever the workspace is not read with certainty: the statement is then
`not_affected`, as without Bazel. A lock elsewhere that lists the same package is the
lock of another project and decides nothing for this one: in a directory beside the project,
below it (but for a `packages.lock.json`, see above), or above it without naming it among the
importers of a pnpm workspace (a pnpm app
beside a Java build; a project with a lock of its own under a root whose lock a hub reads; a
Python or Ruby project below the directory of the file a hub reads). The workspace is not
read with certainty when a module file is missing, cannot be read or holds a statement the
reader does not follow (a `load`, an `if`, a hub proxy handed to anything but `use_repo` or
`inject_repo`); when the call gives its file as anything but a plain string label of the
main repository, passes `*` or `**`, or is a `pip.parse` with `uv_lock`, whose packages
rules_python 2.2.0 and later can take from that file, or a `crate.from_cargo` with a
cargo-bazel lock (`lockfile`), which the hub builds from until a repin, or without
`cargo_lockfile`; when any `nuget.from_lock` call gives a `nuget_config` that is no such
label or cannot be read, or passes `*` or `**`; when the lock cannot be read, is
larger than 64 MiB, or is a link that leads out of the Bazel root (Bazel follows such a
link; socket-patch reads no file outside the root); and when a `WORKSPACE`,
`WORKSPACE.bazel` or `WORKSPACE.bzlmod` at the root holds more than a `workspace(...)` call.
Bazel 7 reads that file beside `MODULE.bazel`, and its calls are not read yet; Bazel 9 never
reads it, so a workspace on Bazel 9 that still has such a file keeps its `not_affected`
statements although nothing builds the patched copy. A workspace without a `MODULE.bazel`
is not read at all. In each of these the document is the one of a
project without Bazel. Flags outside the committed files (`--override_repository`, an rc
file) and BUILD files are not read either.

A Maven artifact differs in one of these, the `WORKSPACE` file. Its hubs are read as
[Bazel workspaces: Maven](#bazel-workspaces-maven) says, by the reader hosted mode writes
its entries by. While `.bazeliskrc` or `.bazelversion` names a Bazel release from 7.0 on,
such a file changes nothing for a jar that a pinned hub of `MODULE.bazel` fetches: that
Bazel reads `MODULE.bazel` whatever the file holds, and a `maven_install` there is another
hub, which no mode patches either. That is so for a `maven_install` that the file calls
through a function of a `.bzl` file as well, which is not seen at all: it cannot put the
patch into the hub that was read. Where only such a hub fetches the jar, nothing is said.
While neither file names a release (also `latest`, a range, a release candidate), a
`WORKSPACE` file that defines a repository leaves the statement as without Bazel, as for
the other ecosystems: an older Bazel builds from that file alone. In the other cases the
document of a Maven artifact is the one of a project without Bazel as well (a lock of a
hub is read up to 16 MiB): when no pinned hub that was read fetches the jar at that
version, when the block holds the entry of the patch, and in the doubts that the list of
the artifact above names.

Three more things change no statement. A call counts only when it is a statement of its own,
which Bazel runs once: one in a comprehension, behind an `and`, in a conditional or in the
arguments of another call may never run. Of a pnpm lock the project documents are read: a
package that only the document pnpm 11 keeps for its own configuration lists is not one
rules_js links. And a patch whose record names no advisory gets no statement from any run,
so it is not looked at here: a run over such a patch alone ends as it does without Bazel.

Only a patch that the run found in place is looked at. Where the installed copy on the
machine is missing or is not the patched one, `vex` ends as it does without Bazel: no
statement for that package, and exit 1 (`no_applicable_patches`) when it was the only one,
although the hub builds the upstream package all the same. `vex --no-verify`, which attests
the record, says `affected` there. Measured by hand, without Bazel, for a Maven jar.

The document and the build are tested to agree on real Bazel 9.3.2, 8.8.2 and
7.7.2 for four shapes, all under Bzlmod: Go through gazelle's
`go_deps.from_file(go_mod = "//:go.mod")` with
`go_deps.config(check_direct_dependencies = "error")` and the module required directly in
`go.mod` (hosted and vendored mode), npm through
aspect_rules_js's `npm.npm_translate_lock(pnpm_lock = "//:pnpm-lock.yaml")` (hosted and
vendored), PyPI through rules_python's `pip.parse(requirements_lock = "//:requirements.txt")`
(hosted, and vendored as a download cache), and RubyGems through rules_ruby's
`ruby.bundle_fetch(gemfile_lock = "//:Gemfile.lock")` without `gem_checksums` (hosted, and
vendored as the gem's committed archive). There
the build prints the patched package, and the document of the run (`--vex`), of `vex` and of
`vex --no-verify` is one `not_affected` statement that names the package and the patch; the
first two are the same in a checkout with the same files that Bazel has not built in, and
after the undo `vex` writes no document. For PyPI on Bazel 8.5 and later a hosted scan leaves
`MODULE.bazel.lock` stale, so the document is there before a frozen build passes: a build with
`--lockfile_mode=error` fails until a build that may update the lock has run, and the updated
lock has to be committed.

Three more flows hold the document of `vex` to their patched build on the same releases,
after a hosted scan: Cargo through rules_rust's `crate.from_cargo` with `cargo_config` (and
after a vendored scan), Composer through a rule or a genrule of the project's own that runs
`composer install` from the lock, and NuGet through rules_csharp's `nuget.from_lock` with
`nuget_config`, on a machine whose NuGet folder does not hold the package (and after a
vendored scan that kept its block in `MODULE.bazel`, on the machine that restored the
project as well: `vex` reads the committed package). For Cargo and NuGet a flow of agent
mode holds the documents to the unpatched build as well: the run (`--vex`), `vex` and
`vex --no-verify` each write one `affected` statement, and `vex --no-bazel` one
`not_affected` statement. For these, and for a Maven entry in `MODULE.bazel`,
[Bazel workspaces: what is supported](#bazel-workspaces-what-is-supported) says what the
document does not show.

For Maven, through rules_jvm_external's `maven.install` with a `lock_file`, a flow of agent
mode beside a `pom.xml` holds the documents to the unpatched build on Bazel 9.3.2 and 7.7.2:
the run (`--vex`), `apply --vex`, `vex` and `vex --no-verify` each write one `affected`
statement. After the hosted command the build is the patched one, and `vex` writes one
`not_affected` statement, as it does after the vendored command in a checkout that only
Bazel builds. `vex --no-bazel`, and the `affected` statement of a hosted pin and of a
vendored copy whose command wrote no entry for the hub, are tested without Bazel.

For no other Bazel shape do these pages say that the document and the build agree, and in
these the document is still wrong (`not_affected` while Bazel builds the unpatched package, or while
the build is broken):

- **Agent mode beside rules_js, rules_python, rules_ruby, rules_rust or rules_csharp**,
  wherever the statement does not say `affected` above. `npm_translate_lock` is given an
  `npm_package_lock` or a `yarn_lock`, which are not read, or `pip.parse` a `uv_lock`.
  `crate.from_cargo` is given a cargo-bazel lock (`lockfile`) or no `cargo_lockfile`, or the
  crates come through `crate.from_specs` or a `crates_repository` of a `WORKSPACE` file.
  Any `nuget.from_lock` call is given a `nuget_config` that is not read, or passes `*` or
  `**`. The hub reads a lock above
  the project that does not name the project among its importers: also the `Cargo.lock` of
  a Cargo workspace, for a run in one of its members. The hub reads a lock
  below the directory the command runs in, other than a `packages.lock.json`: a run at the
  repository root while the hub reads `web/pnpm-lock.yaml`. A Python or Ruby project lies
  below the directory of the file the
  hub reads. The call is not a statement of its own, or passes `*` or `**`. A `WORKSPACE`
  file at the root defines something, or the workspace has no `MODULE.bazel`. Measured for
  rules_js, rules_rust and rules_csharp, which build from the lock and never read the
  patched copy.
- **A Maven patch beside rules_jvm_external**, in any mode, wherever the statement does not
  say `affected` above: the hub that fetches the jar is not read with certainty (also a
  hub whose `use_extension` cannot be read, beside an entry of the patch); the
  checkout does not say that Bazel reads `MODULE.bazel` as it stands (an rc file that names
  `enable_bzlmod` or `--ignore_dev_dependency`, a `WORKSPACE` file beside no named
  release); or the jar reaches Bazel in a way that
  [Bazel workspaces: Maven](#bazel-workspaces-maven) lists as not seen (a hub of another
  Bazel module, a `maven_install` inside a function of a `.bzl` file).
- **Vendored mode for PyPI**, where the workspace is not read with certainty: a
  `WORKSPACE` file that defines something, no `MODULE.bazel`, a call that is not a statement
  of its own, a file that is not given as a plain string label. And where the line that
  points at the copy is in a requirements file that the file the call names brings in with
  `-r`. Measured for PyPI, where the build fails.
- **A gem vendored by its path** beside `ruby.bundle_fetch`. rules_ruby 1.0.0-rc2 runs
  `bundle install` in a repository that holds the Gemfile, its lock and the files the call
  lists as `srcs`, so the path of the copy does not exist there unless every file of the copy
  is listed. Measured on the three releases: the build fails, and the statement still says
  `not_affected`. Vendored mode writes that form beside such a hub only with
  `--allow-vendored-in-bazel`, so this is the state of a project vendored with the switch or
  by an earlier release.
- **Vendored mode for NuGet** beside `nuget.from_lock`, where the package is vendored and
  `MODULE.bazel` does not hold its block: a run with `--allow-vendored-in-bazel`, a package
  that an earlier release vendored, a block that was taken out by hand. rules_csharp 0.5.0
  then reads the path of the committed copy as a URL. `vex` reads
  `nuget.config`, the lock and the committed package, and not the block. Measured for the
  first two, where the build fails. With the block in place, a build that may not fetch
  (`--nofetch`) can build the unpatched package while the statement says `not_affected`.
- **A vendored package whose own files the hub does not read**, while the lock the hub does
  read still lists the registry's package: a uv or Poetry project vendored through
  `pyproject.toml` and its lock while `pip.parse` reads a requirements file exported before;
  an npm package vendored through `package-lock.json` while `npm_translate_lock` reads a
  `pnpm-lock.yaml`. Bazel builds the registry's package. The check of an installed copy is
  not applied to them yet: rules_js can rewrite the pnpm lock from the other files under
  `update_pnpm_lock`, `npm_package_lock` or `yarn_lock`, and rules_python can take the
  packages from `uv_lock`, so the lock a call names does not always decide.
- **Hosted mode for PyPI**, when a `pip.parse` or `pip_parse` takes the requirements of the
  build's platform from another file than the one socket-patch rewrote.
- **Go** under a `go_repository` rule of a `WORKSPACE`, in hosted and vendored mode; and
  under `go_deps` when another Bazel module of the build requires a higher version of the
  patched module, because gazelle then builds that version and drops the replacement.

Do not publish a document for an artifact that Bazel built outside the shapes listed above
as tested. A project that Bazel does not build is not concerned: beside a Bazel workspace
whose files name none of its locks, `vex` says what it says without Bazel.

## Supported platforms

Prebuilt binaries are published for:

| Platform | Architecture |
|----------|-------------|
| macOS | ARM64 (Apple Silicon), x86_64 (Intel) |
| Linux | x86_64, ARM64, 32-bit ARM hard-float (`arm-unknown-linux-gnueabihf` / `-musleabihf`), i686 |
| Windows | x86_64, ARM64, i686 |
| Android | ARM64 |

Linux binaries come in two builds per architecture. The glibc build starts on
glibc 2.17 (RHEL 7) and later from 5.2.1; the x86_64, ARM64 and i686 builds of
5.2.0 need glibc 2.18. The musl build is statically linked and needs no libc
on the system.

## Existing project patches

Socket Patch treats declared project patches as a separate source of ownership.
`scan` and `apply` skip their packages and report `user_patch_conflict`;
explicit `get` and `vendor` refuse the conflict before patching. Use
`--allow-patch-conflicts` only after reviewing how the fixes interact. This flag
permits an attempt; it does not merge diffs or bypass unsupported backend cases.
Installed file content that matches neither the original nor Socket-patched hash
also fails by default. See the [CLI contract](../crates/socket-patch-cli/CLI_CONTRACT.md#existing-project-patches)
for exact matching rules, diagnostics and detection limits.

The protection applies before any comparison of changed filenames. Two fixes can
interact even when their diffs do not overlap, and a package manager may reapply
its own diff after Socket changes the dependency source.

| Mechanism | Research and interaction |
| --- | --- |
| pnpm | [`pnpm patch`](https://pnpm.io/cli/patch) records `patchedDependencies`; selectors can be exact versions, ranges, or bare names. Configuration moved into [`pnpm-workspace.yaml`](https://pnpm.io/settings). pnpm's [selector grouping](https://github.com/pnpm/pnpm/blob/v10.20.0/patching/config/src/groupPatchedDependencies.ts) treats `*` as all versions, including prereleases. Both declarations and lock markers matter, including before installation. |
| Yarn | [`patch:`](https://yarnpkg.com/protocol/patch) changes package source at fetch time. [`yarn patch`](https://yarnpkg.com/features/patching) keeps the diff separately; replacing a locator is not a merge of that diff with Socket's artifact. Yarn builtin compatibility patches are distinguished from user patch paths. |
| `patch-package` | Its [documented workflow](https://github.com/ds300/patch-package) applies diffs after installation, supports workspace-local setups and `--patch-dir`. Its [filename parser](https://github.com/ds300/patch-package/blob/master/src/PackageDetails.ts) identifies scoped/nested targets, patch sequences and dev-only patches. Looking only for a dependency on `patch-package` is insufficient. |
| npm / Bun | [npm patch](https://docs.npmjs.com/cli/v12/commands/npm-patch/) and [Bun patch](https://bun.sh/docs/pm/cli/patch) persist project diffs. Socket's pre-existing native npm/Bun backend refusals remain in force after consent; a successful source rewrite alone does not establish that the user's diff was preserved. |
| Composer | [Composer Patches](https://docs.cweagans.net/composer-patches/usage/defining-patches/) accepts inline and external definitions. [Configuration](https://docs.cweagans.net/composer-patches/usage/configuration/) can relocate that file, and dependencies can provide patches. [`patches.lock.json`](https://docs.cweagans.net/composer-patches/api/patches-lock-json/) is additional read-only evidence. |
| Cargo / Go | Cargo's [`[patch]`, `[replace]`, and `paths`](https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html) and Go's [`replace`](https://go.dev/ref/mod#go-mod-file-replace) can select a user fork or directory. These source choices must not be treated as pristine registry copies. Socket-owned wiring is distinguished from user replacements. |

Python local/VCS sources, Ruby path/git dependencies, JVM dependency substitutions,
NuGet source choices, and custom build hooks do not share a portable diff registry.
Their existing source/layout restrictions still apply; the consent detector does
not claim to interpret every possible plugin, script or external patch pipeline.
Unknown edits in a file Socket would replace are protected by the default hash
mismatch refusal. A separate, untouched file with an unrecorded local fix cannot
be detected by that hash check.

Patch declarations and diffs remain the user's files. Consent is not persisted in
`socket.yml`, the manifest, or an environment variable; an automated hook must
specify it deliberately on each invocation if the project intends to combine
patches. Review the resulting installation and run the project's own tests.
