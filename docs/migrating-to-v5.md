# Migrating to v5

v5 makes hosted patching the default workflow. Review these changes before running
existing scripts against the new CLI; the [changelog](../CHANGELOG.md) and
[CLI contract](../crates/socket-patch-cli/CLI_CONTRACT.md) cover the full release.

## Defaults and stored state

- Bare `scan` and `get` now patch in hosted mode when the project has no patch
  state yet. `scan` never prompts; hosted and vendored `get` do not prompt either.
  `scan` discovers patches from project dependency files and writes hosted
  references. Supported lockfiles work from a fresh checkout before installing
  dependencies; install or resolve first where the selected
  [mode or ecosystem](ecosystems.md) requires it, such as agent mode or
  sbt / scala-cli. Use `scan --dry-run` for a preview or `--mode agent` to retain
  in-place patching.
- A bare `scan` or `get` keeps the mode a project already uses: a project with a
  vendor ledger (`.socket/vendor/state.json`) stays vendored, and one whose
  `.socket/manifest.json` holds patches stays in agent mode. Switching modes needs an
  explicit `--mode` (for example `scan --mode hosted` converts a vendored project in
  place). A project holding both agent and vendored patches, or vendored patches
  beside hosted pins in its lockfiles, must pass `--mode` (`mode_ambiguous`,
  exit 2). Global scans and a mode-less
  `scan --prune` do not acquire new patches; `--prune` still performs cleanup.
- Hosted state lives in dependency files. No command writes
  `.socket/vendor/redirect-state.json`. Legacy hosted records can still supply
  metadata, but do not replace live references.
- Hosted `rollback` and `remove` reconstruct upstream registry entries and
  generally need network access. They refuse unsupported restoration, including
  binary `bun.lockb`, with a version-control recovery hint.
- `rollback` now removes patch records and unused artifacts as well as restoring
  dependencies. Pass `--preserve-state` to retain local state for reuse.
- `scan` / `get --mode vendored` need no agent manifest. Commit
  `.socket/vendor/state.json` with the artifacts. `repair` restores missing agent
  patch data or missing/corrupt vendored artifacts using existing records. It no
  longer reconstructs a missing vendor ledger from lockfiles; restore the ledger
  from version control.
- Vendored Cargo patches move into workspace-root `Cargo.toml` and use
  `<version>+socket.<uuid>` versions. Re-running vendoring or repair migrates
  older wiring. The tag is visible in `CARGO_PKG_VERSION`; see
  [Cargo details](ecosystems.md#cargo-vendored-wiring-in-cargotoml).
- `--manifest-path` (`SOCKET_MANIFEST_PATH`) now selects one project for every
  command: the vendor ledger `.socket/vendor/state.json` and its artifacts are
  read and written in the manifest's project, never in `--cwd`'s. Hosted and
  vendored `scan` / `get` and `vendor` (other than `--check`) rewire `--cwd`'s
  lockfiles, so they refuse a manifest in another project with
  `manifest_path_foreign_project` (exit 2). So do `apply --vex` and agent-mode
  `scan --vex`, which patch `--cwd` but would attest the manifest's project.
  Run them from the manifest's project, or use standalone `vex`.
  A manifest file outside a `.socket/` directory (`--manifest-path
  state/patches.json`) moves only the manifest; the project stays `--cwd`.
  Cleanup beside such a manifest removes unreferenced blobs only: delete a
  pre-v5 `diffs/` or `packages/` archive left there by hand.
- `list` succeeds on an empty project. Hosted results identify lockfiles instead
  of a hosted ledger. Scripts must use the updated
  [JSON shapes and exit codes](../crates/socket-patch-cli/CLI_CONTRACT.md#json-output-shapes).
- A token whose organization cannot be resolved no longer queries
  `/v0/orgs/default/…`. When no `--org`, `SOCKET_ORG_SLUG` or socket-cli
  `defaultOrg` is set and `GET /v0/organizations` fails, the whole run uses the
  public proxy anonymously (free patches only) and warns once; `scan --json`,
  `get --json` and `vex --json` report it as `api_auth_fallback` in `warnings[]`. Set `--org` or
  `SOCKET_ORG_SLUG` to get org patches. The org is resolved once per run, so an
  embedded `--vex` no longer resolves it again.

## Package targeting

`get <name>` now selects an exact package name instead of automatically choosing
the nearest fuzzy match. For example, `get yaml` never selects `yaml-ast-parser`;
near names are suggestions only. It queries every installed version of the
selected package, including older nested copies. If a script should select only
one release, use a versioned PURL such as `pkg:npm/lodash@4.17.20`.

`get`, `remove`, and `rollback` share these package/patch target forms:

| Target | Meaning |
| --- | --- |
| Package name, such as `lodash` or `@babel/core` | Every installed version for `get`; every recorded version for `remove` / `rollback`, including vendor records and hosted pins |
| Versionless PURL, such as `pkg:npm/lodash` | Select the package across versions, with an explicit ecosystem |
| Versioned PURL, such as `pkg:npm/lodash@4.17.20` | Select that release; an unqualified PURL covers its release variants, while a qualified PURL selects one variant (for `remove` / `rollback`, a hosted pin carries no qualifier, so a qualified PURL selects the hosted pin of its release) |
| Patch UUID | Select one patch; `socket-patch <UUID>` is shorthand for `get <UUID>`, including after root flags such as `--json` |
| CVE or GHSA ID | Search by advisory with `get`; these IDs do not select records for `remove` / `rollback`, so use the package PURL or patch UUID there |

Name matching uses the same case-insensitive rules as `scan --package`, including
PyPI normalization of `.`, `_`, and `-`. A full-name match takes precedence:
`get lodash` selects `lodash` when both it and `@types/lodash` are installed. A
last-segment name such as `core` is accepted only when it identifies one package.
If it reaches both `@angular/core` and `@babel/core`, `get`, `remove`, and `rollback`
refuse it with exit 1 and `error.code: "ambiguous_target"` under `--json`, before
changing any patches. The message lists exact versionless PURLs to use instead.
The same name in two ecosystems also needs a PURL to disambiguate it. Multiple
versions of one package are not ambiguous. `scan --package` and `socket.yml`
continue to select every package a name matches. Go major-version suffixes such
as `v2` alone do not select modules; use the full module path or PURL.

`get --ecosystems` now scopes package-name discovery and filters every search
result and UUID selection before any patch is written, in every mode. A UUID
outside the selected ecosystems returns `status: "notFound"` with exit 0. A
name absent from a nonempty package inventory returns `status: "noMatch"` with
exit 0, without searching for or applying a suggested package. An empty inventory
returns `status: "noPackages"`. Scripts should inspect these statuses instead of
assuming exit 0 means a patch was selected.

`rollback` also accepts path globs. An npm scoped name such as `@babel/core` is
always a package target. A slash-containing name such as `monolog/monolog` is a
package target when it selects a recorded patch or hosted pin; otherwise it is
treated as a path glob. Use an explicit path such as `./monolog/monolog` or a
quoted glob such as `'node_modules/**'` to select installed copies by location.

```sh
socket-patch get yaml --ecosystems npm --dry-run
socket-patch get pkg:npm/lodash@4.17.20 --dry-run
socket-patch remove pkg:npm/@babel/core --dry-run
socket-patch rollback pkg:composer/monolog/monolog --dry-run
```

## Service-only vendoring

v4 could build patched artifacts locally, with `auto` as the default acquisition
policy. v5 downloads new artifacts only from the patch service:

- `--vendor-source build` and `SOCKET_VENDOR_SOURCE=build` are rejected as usage
  errors (exit 2). Remove that configuration or change it to `service`.
- `service` is the new default. `--vendor-source auto` and
  `SOCKET_VENDOR_SOURCE=auto` remain compatibility aliases for `service`; they no
  longer select a local build fallback.
- Missing or pending service artifacts, network errors, and integrity mismatches
  do not trigger a local build fallback, even when the original package is installed.

Healthy committed artifacts can still be reused offline. Commit `.socket/vendor/`,
including `state.json`, and the dependency-file changes the CLI reports. Installing
those patched packages needs neither Socket API access nor the Socket Patch CLI;
unpatched dependencies still need their normal registry, mirror, or cache.
Fetching a new artifact or redownloading a missing or corrupt one requires service
access. See [vendoring and offline installs](usage.md#vendoring-and-offline-installs).

## JSON output

All public commands now use one JSON envelope: `command`, `status`, `dryRun`,
`events`, and `summary`, with command-specific fields alongside them. Update
scripts that read the old `scan`, `get`, or `rollback` shapes:

| Previous output | v5 replacement |
| --- | --- |
| `patches[]`, nested apply/vendor results, or rollback's `results[]` | `events[]` with an `action` per outcome |
| Top-level action counters such as `applied` or `rolledBack` | `summary.applied`, `summary.rolledBack`, and the other event counters |
| String `error` or top-level `errorCode` | `error.message` and `error.code` |
| Snake-case statuses such as `partial_failure`, `not_found`, or `no_match` | `partialFailure`, `notFound`, or `noMatch` |

Per-event `error` and `errorCode` remain strings; diagnostic codes remain
snake_case. Run-level advisories use `warnings[]` entries with `code` and `detail`.
Dry runs use the same envelope with `dryRun: true`.

Argument-parsing errors and invalid `--cwd`, `--global-prefix`, or
`--manifest-path` values still exit 2 with stderr output and no JSON. Check the
exit status before processing stdout. For example, in Bash:

```bash
set -o pipefail
socket-patch scan --json | jq -r 'select(.status == "error") | .error.code'
```

See the [JSON contract](../crates/socket-patch-cli/CLI_CONTRACT.md#json-output-shapes)
for event fields, status values, and removed keys.

## Installation channels

v5 distributes standalone binaries, Cargo crates, and npm packages. The RubyGems
CLI distribution and the `socket-patch-hook` / `socket-patch-bundler` helpers are
no longer published. Python and Ruby projects remain supported.

The PyPI distribution of the CLI stopped at 4.0.0 and is not published with
every v5 release: 5.0.0, 5.1.0 and 5.2.0 have no wheels, and
`pip install socket-patch` installs 4.0.0 until a v5 release publishes them.
From then on `pip install --upgrade socket-patch` (or `pipx upgrade socket-patch`,
`uv tool upgrade socket-patch`) moves a 4.x install to v5, so pin the version
in a job that installs `socket-patch` from PyPI, or read this guide before the
job picks v5 up. v5 wheels carry the same binary as every other channel and
do not offer the `hook` extra.

Remove the old CLI with the manager that installed it (`pip uninstall socket-patch`,
`pipx uninstall socket-patch`, `uv tool uninstall socket-patch`, or
`gem uninstall socket-patch`). Install through a
[supported channel](../README.md#installation), update CI bootstrap commands, and
run `socket-patch --version` to check which binary your shell finds.

## Support tiers

v5 keeps every lockfile format in the support matrix, including the ones the package
managers have retired. The [v5 support tiers](ecosystems.md#v5-support-tiers) say how
mature each one is.

- **Experimental:** what socket-patch does for a project in a Bazel workspace. It is new
  in v5.x and can change in any v5.x release; see
  [Bazel workspaces: what is supported](ecosystems.md#bazel-workspaces-what-is-supported).
  Hosted and vendored mode for PDM (`pdm.lock`) are in this tier from v5.2.0: both
  refuse the lock that PDM 2.29.8 and later write. Agent mode for PDM is unaffected.
- **Beta:** Maven and Gradle in hosted and vendored mode, and sbt / Mill / scala-cli.
  They work for the documented build shapes. Run the build before you rely on the
  result or on a `--vex` document.
- **Legacy:** binary `bun.lockb` (hosted and vendored), vendored pnpm 7/8 locks
  (lockfileVersion 5.4 / 6.0) and vlt locks from before 1.0.0-rc.15. They keep
  working in v5, with an upgrade path and an undo path for each. Plan to move to text
  `bun.lock`, pnpm 9+ or vlt 1.0+; a future major release may stop writing these
  formats.
- No v5.x minor or patch release removes a format or makes one refuse that v5.0
  accepts. See the [support policy](ecosystems.md#support-policy).

## Retire `setup` hooks

`socket-patch setup` is removed. Existing hooks may still call `apply`, but v5 no
longer creates or maintains them.

To move an agent project to hosted mode, run `socket-patch rollback`, then
`socket-patch scan`, review and commit the changes, and reinstall dependencies.
To stay in agent mode, retain `.socket/` and explicitly run `socket-patch apply`
after dependency installs in CI.

Remove only the Socket-managed portions of old hooks, preserving other commands:

| Ecosystem | Cleanup |
| --- | --- |
| npm / pnpm / yarn / bun | Remove the Socket Patch `apply --silent --ecosystems npm` command from `package.json`'s `postinstall` and `dependencies` scripts; remove empty script keys |
| Composer | Remove `socket-patch apply --offline --silent --ecosystems composer` from `post-install-cmd` and `post-update-cmd` |
| Python | Remove `socket-patch[hook]` from requirements or project dependencies, and uninstall `socket-patch-hook` in affected environments |
| Bundler | Remove the managed `plugin "socket-patch", path: ...` Gemfile block; remove `.socket/bundler-plugin/`, `.socket/gem-plugin-stamp`, and its `.socket/.gitignore` entry. Then, in **every** checkout that ran `bundle install` under v4 (each developer machine and persistent CI runner, not only yours), run `bundle plugin uninstall socket-patch` or delete `.bundle/plugin/`: the registration lives in the uncommitted `.bundle/`, and once the plugin directory is gone Bundler 2.3–2.5 fail every `bundle install` with a `LoadError` (2.6+ warn on each run). `scan` and `apply` report a leftover registration as `gem_bundler_plugin_stale` |

Use `socket-patch list` to inspect the remaining patch set. For agent projects,
run `socket-patch apply` once after migration to confirm the manifest still applies.

## Vendored Maven

v5 vendors every Maven project through the suffixed backend that reactors
already used. A single-module `pom.xml` is now handled as a reactor of one.
Vendoring it changes these files:

- `pom.xml`: the dependency's `<version>` becomes `<version>-socket.<hex8>`. A
  `<dependencyManagement>` pin is added, and a `socket-patch-vendor` fallback
  `<repository>` inside `<!-- socket-patch:begin -->` / `<!-- socket-patch:end -->`
  markers.
- `.mvn/maven.config`: two lines that let Maven 3.9.2+ read the committed tree.
- `.socket/vendor/maven2/<group-path>/<artifact>/<version>-socket.<hex8>/`: the
  patched jar, its pom and checksums. This replaces `.socket/vendor/maven/<uuid>/`.

A project vendored before v5 still has the old wiring: a
`socket-patch-vendor-<uuid>` `<repository>` in `pom.xml` and a
`maven_pom_repository` entry in `.socket/vendor/state.json`. v5 does not
migrate it. `vendor`, `scan --mode vendored` and `get --mode vendored` refuse
that project with `vendor_jvm_shape_unsupported` (reason `legacy_maven_root`)
and change nothing. Migrate it once:

```sh
socket-patch vendor --revert   # restores pom.xml byte for byte
socket-patch vendor            # or: socket-patch scan --mode vendored
```

`remove`, `rollback` and switching to hosted mode still unwind the old wiring.

`socket-patch vex` attests a single-module project vendored by v5 from
`.socket/vendor/state.json`, as it already did for reactors. Commit that file:
without it the suffixed pin is not attested. The pre-v5 `<repository>` wiring
was also attested from `pom.xml` alone.

Without a Maven Wrapper (`.mvn/wrapper/maven-wrapper.properties`) the CLI can't
tell which Maven builds the project, so `vendor` reports two
`vendor_jvm_degraded` warnings, `maven_f_outside_root` and
`maven_mirror_of_all`. The patch is still applied. To clear them, add a Maven
Wrapper pinned to Maven 3.9.9 or later. On older Maven, make sure no
`mirrorOf *` mirror captures the `socket-patch-vendor` repository.

These codes are no longer emitted: `vendor_maven_local_cache_shadow` (a cached
original version can't shadow the suffixed pin),
`vendor_maven_multimodule_unsupported`, `vendor_maven_pom_project_missing` and
`vendor_gradle_unsupported` (a root with no JVM build is now
`vendor_jvm_shape_unsupported` with reason `no_build_file`),
`vendor_maven_pom_unreadable`, `vendor_maven_pom_unavailable` and
`vendor_maven_pom_downloaded`. `legacy_maven_root` is now a refusal for the
whole root, not a `vendor_jvm_degraded` warning on mixed Maven + Gradle roots.

## Retired spellings

| Removed | Replacement |
| --- | --- |
| `scan --redirect` | `scan --mode hosted` |
| `scan --detached` | `scan --mode vendored` is already manifest-free |
| `--mode host`, `--mode redirect`, `--mode vendor` | `hosted`, `hosted`, `vendored` respectively |
| `get --one-off`, `rollback --one-off`, `SOCKET_ONE_OFF` | No replacement; these had no implementation |
| `SOCKET_PATCH_PROXY_URL` | `SOCKET_PROXY_URL` |
| `SOCKET_PATCH_DEBUG` | `SOCKET_DEBUG` |
| `SOCKET_PATCH_TELEMETRY_DISABLED` | `SOCKET_TELEMETRY_DISABLED`; the old name still turns [telemetry](configuration.md#telemetry) off |
| `scan --apply` | `scan --mode agent` |
| `scan --vendor` | `scan --mode vendored` |
| `get --no-apply` | `get --save-only` (`SOCKET_SAVE_ONLY` is unchanged) |
| `--vendor-source build`, `SOCKET_VENDOR_SOURCE=build` | Remove the setting or use `service`; `auto` is now a service-only alias |
| `socket-patch download` | `socket-patch get` |
| `socket-patch gc` | `socket-patch repair` |
| `--download-mode`, `SOCKET_DOWNLOAD_MODE` | No replacement; patch content is always fetched as per-file blobs |
| `SOCKET_FORCE` | Pass `--force` to the one command that needs it (`apply`, `vendor`, `--update`); the variable is now ignored |

A removed spelling is a usage error (exit 2). `scan --sync` stays as the
shorthand for `scan --mode agent --prune`.

Legacy `.socket/packages/` and `.socket/diffs/` archives are no longer read.
Patch data uses per-file blobs (`.socket/blobs/`); cleanup commands remove the
obsolete archives.
