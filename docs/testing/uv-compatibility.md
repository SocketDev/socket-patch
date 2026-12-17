# uv compatibility and production backtests

`socket-patch` supports hosted and vendored Python patches in native uv locks,
PEP 723 script locks, PEP 751 locks, and `requirements.txt`. The tests use real
uv binaries, real PyPI artifacts, and the public Socket patch service. Successful
rewriting alone is not an installation result: the backtest reinstalls from the
rewritten files and compares the installed bytes with the published patch.

This supplements the existing [hosted](hosted-production-e2e.md) and
[vendored](vendored-production-e2e.md) production suites. See the
[ecosystem matrix](../ecosystems.md#mode--ecosystem-matrix) for other package
managers.

## Formats and rewrite behavior

| Input | Hosted | Vendored |
|-------|--------|----------|
| `requirements.txt`, including uv-generated hash continuations | Exact version pins become direct artifact URLs with the patched SHA-256. Extras and markers are retained; hashes for the replaced artifact are removed. | Requirements refer to a committed wheel under `.socket/vendor/pypi/` with its hash. |
| `uv.lock`, native `version = 1`, `[[package]]` | The package source and artifact entry agree on the hosted URL and hash. A paired `pyproject.toml` receives the corresponding uv source configuration. | The package source refers to the committed wheel. The paired `pyproject.toml` records that source. |
| `uv.lock`, experimental `[[distribution]]` (uv 0.1.45–0.2.34) | Follows the entry's own shape: `direct+` string or `{ url = … }` table source, `[[distribution.wheel]]` sub-table or inline `wheels` entry, and source-qualified dependency references where the lock carries them. Rollback restores the entry in the same shape (round-tripped on real uv 0.1.45, 0.2.5, 0.2.15, 0.2.16, 0.2.18 and 0.2.34 locks). Refused: an entry with an sdist and inline `dependencies` when no other registry entry shows their order (it changed at 0.2.23), and, for inline artifacts, a project `exclude-newer` setting, which uv 0.2.12–0.2.27 apply without recording. | Refused (`pypi_uv_legacy_lock_unsupported`): the experimental grammar cannot carry a portable local wheel — through 0.2.6 a relative path source does not parse, and on 0.2.17–0.2.34 `--locked` rejects it while `uv lock` and plain `uv sync` absolutize it. Use uv 0.2.35 or newer. |
| `*.py.lock` with its PEP 723 `*.py` script | Rewrites the lock and the script's uv source metadata together. | Rewrites the lock and script metadata together and commits the patched wheel. |
| `pylock.toml` and `pylock.<name>.toml`, PEP 751 `lock-version = "1.0"` | Uses one `archive` URL with the patched SHA-256. | Uses one `archive` path with the committed wheel's SHA-256. |

Replacing a wheel removes stale sdist entries, sizes, and upload times. A source
archive occupies an sdist/archive entry rather than a wheel entry. Native uv
dependency references are updated when they identify the replaced source.

The native project and script metadata edits matter for ordinary resolution:
changing only the lock's source can make `uv sync --locked` reject the lock, or
let an ordinary `uv sync` restore the registry source. The backtest records
frozen, locked, and ordinary installation outcomes separately where supported.

## Limits

- The installed env is the one uv syncs into. With `UV_PROJECT_ENVIRONMENT` set
  (absolute, or relative to the project), the crawler uses that env in place of
  `./.venv` or an activated `VIRTUAL_ENV`, as `uv sync` / `uv run` do. This
  holds for a project with `uv.lock`, or a `pyproject.toml` that no other
  manager's lock claims. Agent mode patches that env, and the hosted
  stale-install warning and `vex` check it. Run the scan with the same
  `UV_PROJECT_ENVIRONMENT` that `uv sync` used.
- uv 0.0 has no native `uv.lock`; its compatibility lane is compiled requirements.
  `uv pip sync` rejects the bare local wheel paths emitted by vendored
  requirements through uv 0.1.23 (`Unexpected '.', expected '-c', '-e', '-r'
  or the start of a requirement`) and accepts them from 0.1.24; use hosted mode
  or upgrade uv for older binaries.
- `uv lock` itself has a boundary: the subcommand appears in 0.1.42 but panics
  (`not yet implemented`) through 0.1.44 and first writes a lock at 0.1.45,
  the last 0.1 release. Below that, hosted mode covers uv through compiled
  requirements (from 0.0.5).
- uv 0.1.45–0.2.34 write the experimental `[[distribution]]` lock
  grammar; `[[package]]` starts at 0.2.35. The grammar went through three
  shapes, and the hosted rewriter follows the entry's own shape on each axis:
  string sources with sub-table artifacts (`source = "registry+…"`,
  `[distribution.sdist]`, `[[distribution.wheel]]`, source-qualified
  `[[distribution.dependencies]]`) through 0.2.5; string sources with inline
  artifacts (`sdist = { … }`, `wheels = [ … ]`) from 0.2.6 through 0.2.17; and
  inline-table sources (`source = { registry = … }`) from 0.2.18. Emitting the
  wrong shape is not a parse error the user sees: 0.2.18–0.2.34 reject the
  string source and silently ignore the lock (`--frozen` / `--locked` fail,
  an ordinary `uv sync` still installs the patch via the pyproject source),
  and 0.2.6–0.2.17 ignore an unexpected `[[distribution.wheel]]` and try to
  build the direct wheel URL as a source archive. The hosted unwind
  (`rollback`, `remove`, and `scan` dropping a pin) restores the registry
  entry in the shape the entry itself carries. Measured with real binaries
  (macOS arm64, CPython 3.11): every release from 0.1.45 to 0.2.34 records
  each file of a release that the project's `requires-python` admits, on
  every platform (releases up to somewhere between 0.2.19 and 0.2.25 record
  every wheel; later ones drop the wheels `requires-python` excludes), so a
  pure-Python 3 release is re-derivable. uv 0.2.18–0.2.22 write an entry's `sdist` before its inline
  `dependencies` and 0.2.23–0.2.34 after them, which only another registry
  entry carrying both shows. `uv lock` takes no `exclude-newer` through
  0.2.5, takes `--exclude-newer` from 0.2.6, and from 0.2.12 also
  `UV_EXCLUDE_NEWER` and `exclude-newer` in `[tool.uv]` or a project or user
  `uv.toml`. It records the cutoff only from 0.2.28 (at the lock's top level,
  under `[options]` from 0.2.34). The `[[distribution]]` grammar is
  hosted-only: vendored native wiring is refused with
  `pypi_uv_legacy_lock_unsupported`. The refusal is kept because no spelling of
  a committed wheel is stable across that era: through 0.2.6 a relative path
  source cannot be parsed at all (`path+<rel>` is an invalid URL, `path+file:`
  forms resolve against the filesystem root or panic); 0.2.17–0.2.34 install a
  relative `{ path = … }` source under `--frozen` and plain `uv sync`, but
  `--locked` rejects the non-canonical spelling, `uv lock` and plain `uv sync`
  rewrite the path to an absolute one, resolution is relative to the current
  directory rather than the project, and hashes are not verified before
  0.2.34. Use uv 0.2.35 or newer for native vendoring; vendored requirements
  work on the same binaries.
- Vendored native wiring covers every `[[package]]`-grammar release, uv 0.2.35
  onward. uv 0.2.35 and 0.2.36 wrote no root `[package.metadata]` yet (it
  arrived in 0.2.37); on those locks the requires-dist repoint is skipped
  rather than refused, and the package source plus the pyproject
  `[tool.uv.sources]` entry carry the redirect (verified with `--frozen`,
  `--locked`, and ordinary installs). A lock that has metadata but no entry
  for the package is stale and is still refused with
  `pypi_uv_lock_package_missing`.
- Vendored native wiring replaces the release the lock resolves, never
  another one. Every manifest patch is a vendor candidate, including one for
  a release the project has since moved off (a dependency bump, a manifest
  shared across branches). When `uv.lock` resolves the package at another
  version than the patch is for (compared as PEP 440 versions), the patch is
  refused with `pypi_uv_lock_package_missing`, naming both versions, and
  neither file is written; with patches for two releases in the manifest, the
  one for the locked release is wired. The lock entry keeps its own
  `version` line. Earlier releases wired such a patch by rewriting the
  entry's version, which made `uv sync` install the patch's release.
- Native lock versions other than `version = 1`, and PEP 751 versions other than
  `lock-version = "1.0"`, are refused. Lock `revision` values 1 (0.6.0–0.6.14),
  2 (0.6.15–0.8.3) and 3 (0.8.4 onward) are covered by the release-family runner.
- The hosted unwind copies a restored entry's registry and artifact fields
  from another registry package of the lock. A `[[package]]` lock whose
  registry packages are all hosted (a project or script with one dependency)
  has none, so the entry is rebuilt on PyPI's default index with the fields uv
  records at the lock's `revision`: `url`, `hash` and `size` with no
  `revision` (0.2.35–0.5) and at revision 1, those and `upload-time` at
  revisions 2 and 3. Measured with real binaries (macOS arm64): the restored
  `uv.lock` is byte-identical to the one `uv lock` wrote on 0.2.37, 0.3.5,
  0.4.30, 0.5.31, 0.6.14, 0.7.0, 0.8.0, 0.8.4, 0.9.30, 0.10.0, 0.11.19 and
  0.12.17. uv 0.6.15–0.6.17 spell the revision 2 timestamp `upload_time`; their
  entry comes back as `upload-time`, which 0.6.17 accepts (`uv lock --check`,
  `uv sync --frozen`), as 0.7.0 and later accept `upload_time`. The run warns
  `upstream_uv_entry_rebuilt`. The rebuild is refused for a `revision` above
  3, and when a uv setting or environment variable names a package index
  (the registry is then not known to be PyPI). The `project`, `constraints`
  and `script` lanes of `e2e_redirect_uv_build` pin it. A PEP 751 lock or a
  `[[distribution]]` lock with no other registry package is still refused.
- Command availability boundaries observed with real binaries: `uv lock`
  writes a lock from 0.1.45 (see above); `uv export` from 0.4.1, its
  `--output-file` flag from 0.4.7 (the harness reads the export from stdout
  below that); `uv lock --script` from 0.5.17; PEP 751 `uv pip compile
  --output-file pylock.toml` from 0.6.15. Earlier binaries record those lanes
  as unavailable, not as failures.
- After an unwind (`rollback`, `remove`, `vendor --revert`) `uv sync` keeps
  the patched build, because the restored lock pins the same version. The
  unwind warns `vendor_pypi_reinstall_required` /
  `redirect_pypi_reinstall_required` and names `uv sync --reinstall-package
  <name>` (#477).
- `[tool.uv] dev-dependencies` (the pre-PEP 735 dev group) is classified as a
  direct dependency, and every duplicate `requires-dist` / `requires-dev`
  entry for the package (extras, markers) is repointed, so `uv sync --locked`
  accepts the lock. The hosted unwind (`rollback`, `remove`, the hosted →
  vendored takeover) puts each entry's specifier back from the declaration
  uv lowered it from, so one package declared with different specifiers in
  `dependencies`, extras or marker-split lines, or reached through a PEP 735
  `include-group`, rolls back byte for byte (the `extras` and
  `include-group` lanes of `e2e_redirect_uv_build`, uv ≥ 0.4.27). An entry
  whose marker matches no declaration is still refused. Declaration-owned
  simple equality markers (`extra == 'name'`) are matched explicitly. More
  complex `extra` predicates with differing version clauses remain refused,
  as do declarations whose lowered markers are indistinguishable: hosted
  URLs erase the specifiers needed to recover their provenance. Refusals
  leave the lock and paired metadata unchanged. `[tool.uv] constraint-dependencies` /
  `build-constraint-dependencies` naming the package are repointed in the
  lock's `[manifest]` `constraints` / `build-constraints` entries, which uv
  ≥ 0.5.6 serializes with the package's source. uv 0.2.37–0.5.3 serialize
  constraints as `{ name, specifier }` regardless of sources, so on those
  releases the repointed entry makes `uv sync --locked` fail (`--frozen` and
  a plain `uv sync` still install the patch; the plain sync rewrites the
  entry back). The CLI cannot tell those binaries apart from the lock, so the
  repoint emits the advisory `pypi_uv_constraints_require_uv_0_5_6`
  (hosted: `redirect_uv_constraints_require_uv_0_5_6`). The
  project-variant lane below exercises both shapes. Measured with the real
  0.5.4 and 0.5.5 binaries (`scripts/uv-vex-matrix.sh`): 0.5.4 still rejects
  the repointed entry under `--locked`, 0.5.5 accepts it — the effective
  boundary is 0.5.5; the advisory keeps its `0_5_6` name.
- Transitive targets are wired through `[tool.uv] override-dependencies` plus
  a `[tool.uv.sources]` entry. Hosted mode puts a `# socket-patch hosted: …`
  comment line above the override entry it adds; rollback / remove remove
  only a marked entry, so a user's own `<name>==<version>` override survives
  the round trip (#411). uv applies sources to overrides only from
  0.5.6: on 0.2.35–0.5.3 `--frozen` installs the patched wheel from the lock,
  but a plain `uv sync` re-resolves the override against the registry and
  reinstalls the pristine wheel (and rewrites the lock). The CLI cannot tell
  those binaries apart from the lock, so the override branch emits the
  advisory warning `pypi_uv_override_requires_uv_0_5_6` (hosted:
  `redirect_uv_override_requires_uv_0_5_6`, #1569) instead of refusing.
  Measured with the real binaries: 0.5.4 still re-resolves the override,
  0.5.5 already keeps it (effective boundary 0.5.5). When the environment
  already holds the patched install (a `--frozen` sync ran first), 0.2.37 –
  0.5.4 leave that same-version install in place while rewriting the lock to
  the registry, so only the NEXT install from the lock is pristine;
  manifest-less VEX follows the lock and stops attesting either way.
- Symlinked `uv.lock`, `pyproject.toml`, `pylock*.toml`, `*.py.lock` and
  script files are discovered for inventory and `repair`, but every writer
  refuses before touching anything with `redirect_symlinked_file_unsupported`
  (the one symlink code, hosted and vendored alike) — because uv writes through the link
  while socket-patch's atomic stage-and-rename would replace the link with a
  regular file, leaving the target unpatched and the checkout with a type
  change. A symlink that is not one of the files to be written does not block
  vendoring its regular siblings.
- Vendored requirements install on uv ≥ 0.1.24 (the bare `./wheel` path
  grammar). The `--hash` on that line is enforced only by `uv pip sync
  --require-hashes`, which exists from 0.1.32, and by default from 0.5.x;
  through 0.1.29 uv silently ignores hashes. uv ≤ 0.1.23 has no local path
  grammar at all — hosted requirements work there.
- Both uv backends preserve CRLF line endings: the hosted rewriter and the
  vendored `uv.lock` / `pyproject.toml` writer (including the appended
  `[manifest]` and `[package.metadata]` fragments and their revert) keep the
  file's convention. A `pyproject.toml` that mixes CRLF and LF lines keeps
  each line's own ending through vendored uv wiring: only the lines the
  wiring adds or changes are new (they take the ending most of the file's
  lines have), and `vendor --revert` restores the file's original bytes.
  The other writers that render a whole document (hosted mode, Hatch, PEP
  723 script blocks, PEP 751 locks) still write a mixed-ending file all-LF.
- The `[package.metadata]` block of a vendored or hosted wheel is rebuilt
  from the wheel's `Requires-Dist` / `Provides-Extra` headers. Each value is
  written as one TOML string, and a header a lock entry cannot hold is
  refused before any file is written (`pypi_uv_metadata_unsupported`
  vendored, `pypi_lock_parse_failed` for a vendored script lock,
  `python_metadata_unavailable` hosted): a requirement with no
  distribution name, an extra that is not a PEP 508 identifier, a version
  specifier that is not a PEP 440 specifier set, a control character in a
  marker, or a direct reference (`name @ url`). The refusal names the header.
  Hosted mode requires a 64-digit hexadecimal SHA-256 to pin a wheel.
  It reads the headers from the Socket API's answer or downloads the
  wheel if the header block is missing, exceeds 4 MiB,
  lacks `Metadata-Version`, `Name` or `Version`,
  or contains a requirement or extra the lock cannot represent.
  uv reads these strings back strictly: measured on 0.11.19, a `specifier`
  such as `>=1.26.*`, `>=1.26,`, `~=1`, `>=1.0+local` or `===1.0x`, an
  `extras` entry that is not a name, or a malformed `marker` makes every uv
  command fail with `Failed to parse uv.lock`.
- uv workspaces are refused from the root (`pypi_uv_workspace_unsupported` /
  `redirect_uv_project_unsupported`) and from a member directory: a member
  listed by the nearest ancestor `[tool.uv.workspace] members` (no
  standalone `[project]` in between) installs from the root's `uv.lock`,
  whatever locks sit in the member, so both modes refuse it before writing
  (`redirect_workspace_lockfile_elsewhere` hosted,
  `pypi_uv_workspace_unsupported` vendored) instead of rewriting a
  Hatch-configured member as a lockless Hatch project (#1138).
- A project with PEP 621 `dynamic = ["dependencies"]` (or
  `"optional-dependencies"`) gets its requirement list from the build
  backend, so `pyproject.toml` declares nothing the lock root's
  `requires-dist` entry could be restored from. Vendored mode refuses
  `dynamic = ["dependencies"]` outright (`pypi_uv_dynamic_dependencies`).
  Hosted mode refuses, before any write, a package the lock root's
  `requires-dist` lists in such a project
  (`redirect_uv_metadata_unsupported`), since rollback and remove could
  never restore that entry (#639). A package the project only pulls in
  transitively is still wired through `override-dependencies`, which
  rollback and remove undo.
- A script lock requires its paired script and a valid PEP 723 metadata block.
  Missing metadata or an incompatible existing source is reported before either
  file is rewritten.
- A PEP 508 direct reference to the patched package (`six @ https://…whl`,
  `six @ git+…`) in `[project]` dependencies, an extra, a `[dependency-groups]`
  group, the legacy `[tool.uv] dev-dependencies` or a PEP 723 script, or a
  lock entry resolved from a direct URL (uv.lock `source = { url }`, pylock
  `archive = { url }`), is the user's own source. Both modes refuse it before
  any file is written: vendored with `pypi_uv_source_already_exists`, hosted
  with `redirect_uv_project_unsupported` / `redirect_uv_script_unsupported` /
  `redirect_uv_lock_unsupported` (#767). Before, vendored left a lock that
  `uv sync --locked` rejects, and hosted replaced the user's URL with one its
  own rollback then refused to restore.
- `no-sources = true` makes uv ignore every `[tool.uv.sources]` entry, and
  `no-sources-package = [...]` ignores the entries of the packages it names
  (uv 0.10+), so a wired source fails `uv sync --locked` and a plain
  `uv sync` installs the unpatched registry wheel. Both modes refuse it
  before any file is written: vendored with `pypi_uv_no_sources`, hosted
  with `redirect_uv_project_unsupported` / `redirect_uv_script_unsupported`
  (#564). The settings are read where uv reads them (checked against uv
  0.11): a project `uv.toml` replaces pyproject's `[tool.uv]` outright; a
  PEP 723 script's own `no-sources` wins over the project's, while the two
  `no-sources-package` lists combine; and an explicit `no-sources = false`
  disables the list. A script's project settings come from the nearest
  directory at or above it holding a `uv.toml` or a `pyproject.toml` with
  `[tool.uv]` (`uv.toml` first), so a script scanned from `scripts/` under
  a project that sets `no-sources` is refused too, with the parent file
  named (#1501). A project takes its settings from the same lookup, so one
  whose own `pyproject.toml` has no `[tool.uv]` (and no `uv.toml` beside
  it) inherits a parent's `uv.toml` / `[tool.uv]` (`exclude-newer`,
  `resolution`, indexes). The `[tool.uv]` table a wired source adds would
  make uv read the project's pyproject instead and drop every parent
  setting, failing `uv sync --locked`, so both modes refuse it before any
  file is written, naming the parent file: vendored with
  `pypi_uv_ancestor_settings`, hosted with `redirect_uv_project_unsupported`
  (#1545). A parent holding only another project's metadata (a workspace
  root's `workspace` / `sources`, `managed`, `dev-dependencies` and so on)
  sets nothing the project inherits and is not refused. `UV_NO_SOURCES`, `UV_NO_SOURCES_PACKAGE`, the matching
  flags and a user-level `uv.toml` belong to the machine that installs,
  which the scan cannot see.
- `no-binary = true` and `no-binary-package = [...]` make uv install the
  package only from an sdist, and every Socket artifact is a wheel, so a
  wired patch fails every `uv sync` ("marked as `--no-binary` but is itself
  a binary distribution"). Both modes refuse it before any file is written:
  vendored with `pypi_uv_no_binary`, hosted with
  `redirect_uv_project_unsupported` / `redirect_uv_script_unsupported`
  (#1603). The settings are read with the same precedence as `no-sources`
  (project `uv.toml` over `[tool.uv]`, a script's own `no-binary` over the
  project's, lists combined, `no-binary = false` disabling the list, a
  parent's settings for a script whose root sets none). `no-build*` allows
  wheels and is not refused. `UV_NO_BINARY`, `UV_NO_BINARY_PACKAGE`, the
  matching flags and a user-level `uv.toml` belong to the machine that
  installs, which the scan cannot see. A PEP 751 lock uv wrote is
  installed with `uv pip`, which reads the same settings plus `[pip]
  no-binary` (the two add up), and `uv pip compile --no-binary six`
  records six with only its sdist: both modes refuse the lock before any
  write when the `uv pip compile` command line in its header passes
  `--no-binary` naming the package or `:all:`, or the root's `uv.toml` /
  `[tool.uv]` covers it (vendored `pypi_uv_no_binary`, hosted
  `redirect_uv_lock_unsupported`, #1603). The settings count even when
  the header shows `--no-config`: that flag only kept them from the
  compile, and `uv pip sync` reads them.
- For `requirements.txt`, hosted mode skips a wheel and vendored mode
  refuses fresh wiring if the project's uv settings or a `--no-binary`
  line in the file or a `-r` include cover the package. Hosted mode reports
  `redirect_requirements_no_binary` and vendored mode reports
  `pypi_uv_no_binary`. uv 0.11.19 and 0.11.32 still reject the wheel if a later line
  says `--no-binary :none:`. A plain requirements file can be used with
  either installer. Even without uv settings, `uv pip install` rejects
  a wheel covered by an explicit `--no-binary` rule. pip 26.2.1 accepts
  direct wheel paths in that case, so existing vendored and hosted pins
  can still receive new patches for the same release with a warning.
  Hosted mode updates the URL and integrity together.
  With uv 0.11.19, `--no-index --no-binary six` blocks a wheel, while
  `--pre --no-binary six` and `--index-url https://example.invalid/simple --no-binary six`
  permit it. Two `--no-binary` flags on one line cause a parse error, as
  does `--no-binary ${PKG}` even when `PKG` is set. In `[pip]` or `[tool.uv.pip]`,
  `no-binary` takes a list. Only the top-level uv setting takes a boolean.
- When a `-r` include is unavailable, hosted mode warns
  (`redirect_requirements_include_unreadable`). Both modes skip new wheels
  in this case if the project has uv settings or a uv-generated requirements
  file (vendored `pypi_requirements_include_unreadable`). A settings file
  outside the checkout alone does not identify a uv project. An ordinary
  pip project can still use a remote include. Restrictions found in
  readable files still count. The scanner never fetches remote files.
  Provide local copies or inline the contents to make their settings visible.
  For in-memory scans, supply referenced files, including nested includes.
  The selector sees filenames only. It cannot infer arbitrary includes,
  and the scan never resolves `-r` or `-c` paths from the host environment.
- Native projects and scripts resolving multiple versions of the same package
  are refused when a global uv source would replace another version. Supporting
  those cases requires marker-specific source mappings. Standalone PEP 751
  rewriting selects the exact package version; duplicate entries for the same
  name and version are refused when source selection is ambiguous.
- Lock-only discovery (a fresh checkout, no venv) queries the patch API with
  every PEP 440 spelling of an exact pure-release pin as well as the one
  written (`six==1.16` asks for `@1.16` and `@1.16.0`; `==1.16.0` also asks for
  `@1.16`), so it finds the patch the registry keys under its own spelling, as a
  venv-backed run does, and reports the package as not installed (#604).
- Hosted requirements select exact `==`/`===` pins or socket-patch's own
  hosted archive URLs. A user-authored direct reference to the patched release
  (`name @ <url>` on any other origin, `files.pythonhosted.org` and `file://`
  included) is refused with `redirect_requirements_direct_reference` and left
  unchanged. Other versions remain unchanged. A bare requirement is rewritten only when
  one row and one override version identify the selection. Ranges, wildcard
  pins, opaque URLs, and ambiguous unpinned rows are reported as
  `redirect_requirements_version_ambiguous` and preserved.
- A script lock does not replace the main project's lockfile selection merely
  by sharing its directory: its packages supplement the `poetry.lock` or
  `requirements.txt` inventory rather than hiding it, and an unrelated script
  lock does not block vendoring a package from the project's requirements or
  Poetry lock. `uv.lock` keeps its exclusive precedence. When multiple
  applicable package-manager locks coexist, the CLI reports its precedence
  choice and the locks it leaves unchanged.
- Vendored installation needs the committed artifact tree. uv 0.2.35–0.3.5
  cannot build the ROOT fixture from an empty cache under `--offline`
  (`setuptools>=40.8.0` is a build dependency of the fixture, not of the
  patched wheel). `uv sync --no-install-project` exists from 0.3.3 and the
  harness passes it whenever `sync --help` lists it, which is why the 0.3.5
  row passes cold; from 0.4.0 uv no longer builds a root without a
  `[build-system]`, so ≥ 0.4.0 passes regardless; ≤ 0.2.34 vendoring is
  refused, so the case is never exercised there. On 0.2.35–0.3.0 the harness
  retries the install with network access and records it as
  `project-vendored-frozen-sync-root-build-networked`, distinct from any
  failure to install the patched wheel.
- `vendor --revert` refuses to delete a vendored Python wheel while `uv.lock`,
  a PEP 751 lock, a script, or `requirements.txt` still references it and the
  ledger entry has no wiring to replay (the shape `socket-patch repair`
  rebuilds when `state.json` is lost); `vendor_wiring_unknown_revert_blocked`
  names the file. Restore the pre-vendor files (or re-lock) first.

Revert state retains the original wiring. Script and lock edits are treated as a
pair: conflicting changes preserve both files and their recovery state rather
than restoring only one side. When any uv.lock or pyproject.toml record has
drifted, neither file is written. A relock that only re-serializes an array
around socket-patch's unchanged element is not drift: `uv add --dev x` rewrites
the dev group's `requires-dev` line, and `uv add y` sorts `[manifest] overrides`
into its multi-line form. Revert restores or removes just that element.
A formatter that respells the `pyproject.toml` lines without changing what uv
reads is not drift either: pyproject-fmt folds `[tool.uv.sources]` into
`sources.<pkg> = { … }` under `[tool.uv]` and spaces an array's brackets, and
the entry may be requoted, commented or split into a
`[tool.uv.sources.<pkg>]` sub-table. Revert removes the entry while it holds
only the `path` to this patch's wheel, and its `override-dependencies`
element while the array holds what vendoring left in it, in any layout or
order; every other line keeps its bytes. An entry that gained a key, an
edited requirement, or an array the user added to is drift, and so is a
respelled entry whose removal would take a comment along (a comment line
directly above it, or one ending the line before it).
A path source records no specifier, so changing the vendored package's own
declaration (`uv add "six>=1.16"`) leaves uv.lock unchanged. Revert then
restores the `requires-dist`, `requires-dev` and `[manifest] constraints`
entries with the current specifier if it admits the restored release.
When a user override determines the resolved release, uv keeps the original
dependency range alongside the override. Revert preserves both, including
when the override replaces a dependency's marker. Runtime constraints
still apply, while `build-constraint-dependencies` applies in isolated
build environments and may select another release. uv records declarations
even for Python versions outside `requires-python`. Revert preserves their
specifiers when the marker and the supported Python range have provably
disjoint numeric bounds, including `==3.8.*`, `!=3.9.*` and `~=3.9`.
It checks every potentially active branch. The same
rules apply to the `[manifest]` entries in PEP 723 script locks. If the new
requirement excludes that release, revert restores the recorded specifier.
Hosted rollback and newly promoted direct dependencies have no recorded
specifier, so they get an exact pin to the restored version. This leaves
the lock visibly out of date. The `upstream_uv_requirement_changed` warning
identifies the new requirement and tells you to run `uv lock` (or
`uv lock --script <file>` for each affected script) before installing. A compatible edit whose
spelling can't be derived, such as a multi-clause range that different uv
versions order differently, counts as drift and both files stay wired.

## Reproduce the release-family matrix

The matrix pins 42 binaries: the first and the latest release of every uv 0.x
family (0.0 through 0.12), plus the releases on either side of every behaviour
boundary the probes found — `0.1.23`/`0.1.24` (local wheel paths in
requirements), `0.1.44`/`0.1.45` (`uv lock` writes a lock; the subcommand
exists from 0.1.42 and panics `not yet implemented` through 0.1.44),
`0.2.5`/`0.2.6` (sub-table → inline lock artifacts),
`0.2.17`/`0.2.18` (string → inline-table lock sources),
`0.2.34`/`0.2.35` (`[[distribution]]` → `[[package]]`), `0.2.36`/`0.2.37`
(root `[package.metadata]` appears),
`0.4.0`/`0.4.1` (`uv export`), `0.5.16`/`0.5.17` (`uv lock --script`),
`0.6.14`/`0.6.15` (PEP 751 export; lock revision 2) and `0.8.3`/`0.8.4` (lock
revision 3). The full list is `VERSIONS` in `scripts/backtest-uv.py`; the
boundaries were bisected with `scripts/probe-uv-boundaries.py`, which records
the lock grammar, lock revision, command availability (including whether the
`uv lock` subcommand exists and actually writes a lock, and whether `uv export`
accepts `--output-file`), and local-wheel requirement support of any set of uv
releases. The one probe-pinned boundary the matrix does not bracket is the
`uv export --output-file` flag (0.4.6/0.4.7): the harness reads the export
from stdout, so it is a harness detail rather than a compatibility boundary.
This is release-family plus boundary coverage, not a claim that every patch
release was tested.

From the repository root on macOS or Linux:

```sh
cargo build -p socket-patch-cli
cp target/debug/socket-patch /tmp/socket-patch-backtest-bin
python3 scripts/backtest-uv.py \
  --socket-patch /tmp/socket-patch-backtest-bin \
  --socket-patch-revision "$(git rev-parse HEAD)" \
  --python /path/to/python3 \
  --output /tmp/socket-patch-uv-backtest
```

Use Python 3.9 to match the recorded probes; the fixtures declare it as their
minimum. Copy the CLI out of `target/` first so a rebuild cannot swap the binary
under a running matrix. The default list takes roughly half an hour with the
harness's four workers; `--versions` selects a smaller diagnostic run. The
script downloads pinned uv binaries and the pristine urllib3 wheel from PyPI and
verifies their registry hashes. It runs against the public patch proxy without
an API token.

For each binary, the run records command lines, exit codes, output, artifact
hashes, and installed `urllib3/response.py` hashes. It exercises native locks,
plain and hashed requirements, requirements/PEP 751 exports, standalone PEP 751
compilation, and script locks where the uv binary provides those commands.
Unsupported commands remain visible in the results; they are not counted as
successful installation tests. A successful CLI exit with a refusal warning is
also not counted as a successful rewrite.

On every `[[package]]`-grammar binary (uv ≥ 0.2.35) the run adds a
project-variant lane (`variant_matrix` in the script, `variant-<name>-<mode>-*`
cases in `results.json`). Five pyproject shapes are locked fresh, scanned in
hosted and vendored mode, and installed from the patched lock into a fresh
environment with `uv sync --frozen`, `uv sync --locked` (where the binary has
it) and a plain `uv sync`, recording the exit code, whether the lock survived
untouched, and the installed bytes:

- `tool-uv-dev` — `dependencies = []` plus `[tool.uv] dev-dependencies`;
- `dependency-groups` — `dependencies = []` plus PEP 735 `[dependency-groups]`
  `dev` (honoured from uv 0.4.27; older binaries lock an empty project and the
  row records `formatSupported: false`);
- `extras-duplicate` — the package both in `dependencies` and in
  `[project.optional-dependencies]`, so the lock carries two `requires-dist`
  entries for it;
- `constraints` — the package in `dependencies` plus `[tool.uv]
  constraint-dependencies`, giving the lock a `[manifest]` constraints entry
  (skipped as unsupported when the binary records none);
- `transitive` — `requests==2.28.2` with `[tool.uv] exclude-newer =
  "2024-01-01T00:00:00Z"` so urllib3 resolves to 1.26.18 as a transitive
  dependency; the CLI takes the override-dependencies branch, and on uv
  < 0.5.6 the plain `uv sync` row is expected to reinstall the pristine wheel
  (recorded as `installedPatch: false`, see Limits).

A plain `uv sync` that rewrites the lock is recorded (`lockUnchanged: false`),
not raised: it is a real observation, not a harness error. No export or PEP 751
lanes run for the variants. Each version row in `results.json` carries a
`variants` summary. Render a summary alongside the run's output with
`--render-doc-table`:

```sh
python3 scripts/backtest-uv.py --render-doc-table /tmp/socket-patch-uv-backtest/results.json
```

Keep live download grants out of committed evidence. Published patch UUIDs,
archive filenames, hashes, uv versions, and redacted command results are enough
to identify a run. Compare the fresh installed bytes with the patched artifact,
not just with a URL or a success message.

## Manifest-less VEX

Hosted and vendored checkouts carry no `.socket/manifest.json`; `socket-patch
vex` discovers the patch from the wiring files (`uv.lock` + `pyproject.toml`,
`<script>.py.lock` + the script's PEP 723 block, `pylock*.toml`), takes the
record from the ledgers or the patch API, and verifies the installed tree
(hosted) or the committed wheel (vendored). Three layers cover it:

- `crates/socket-patch-cli/tests/e2e_vex_lockfile/uv.rs` — hermetic, every OS:
  every lock shape × hosted / vendored, online / offline / 404, ledger without
  manifest, reverted and half-reverted pairs (including script pairs),
  tampered installed trees and wheel members, spoofed hosts and vendor paths,
  record mismatches, and the embedded `apply --vex` / `vendor --vex` /
  `scan --mode hosted|vendored --vex` paths.
- `e2e_redirect_uv_build` (hosted, wiremock patch API serving the patched
  wheel) and `e2e_vendor_pypi_build` (vendored) — the REAL uv under test
  (`SOCKET_PATCH_UV_E2E_BIN` / `_VERSION` / `_PYTHON` / `_REQUIRED`) builds
  each lane (project, constraints, transitive override, script lock,
  `uv export` / `uv pip compile` / `pip lock` pylock), our CLI wires it, a
  fresh checkout installs from an empty cache and imports the patched bytes,
  then VEX runs with the manifest deleted, with the ledgers deleted, offline
  (`record_unavailable`, zero requests), embedded, and after the wiring is
  reverted with the ledgers left behind (not attested, `--no-verify` too).
  `scripts/uv-vex-matrix.sh` runs every uv 0.N line (0.1.45, 0.2.37, 0.3.5,
  0.4.30, 0.5.3–0.5.6, 0.6.17, 0.7.22, 0.8.24, 0.9.30, 0.10.12, 0.11.33,
  0.12.17) through both suites, plus the live-production uv legs with
  `UV_VEX_MATRIX_PRODUCTION=1`.
- This backtest's `vex_matrix` phase (`vex-backtest.json`): the same steps over
  the installed production cases (`project`, `export-pylock`, `pylock-direct`),
  recording `vexAttested`, `vexMarkers` and `vexSkip` per row.

Lanes a release lacks are reported `n/a`: uv 0.1.45 writes the
`[[distribution]]` grammar (hosted only; vendored is refused as above), script
locks need `uv lock --script` (0.5.17), pylock lanes need `uv pip sync
pylock.toml` (0.7).

Full run results belong with the source revision and toolchain versions in CI
artifacts or a local output directory. See the [testing guide](README.md#ci-and-results).
