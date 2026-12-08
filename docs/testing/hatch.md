# Hatch patch compatibility

Hatch 1.x projects support hosted wheels and vendored wheels through exact
PEP 508 declarations in `project.dependencies`, optional dependencies, and
Hatch environment `dependencies` / `extra-dependencies`. External
`hatch.toml` tables override the corresponding top-level `tool.hatch` keys.
Project references enable Hatchling's `allow-direct-references` setting.
Vendored references use `{root:uri}` so checkouts remain relocatable,
except to a path containing a `%XX` escape, `#`, `?`, `;`, or whitespace
other than a space: Hatch's `{root:uri}` escapes only spaces, so pip reads
the expanded URL as an escape, fragment or query, or rejects it (#547). A vendored scan or `vendor` run from such a path
is refused before writing; hosted and agent mode are unaffected.
Vendored environment references require Hatch >=1.2 on PATH; preflight verifies the
installed version because Hatch 1.0 and 1.1 do not expand that context.
Vendored Hatch requires the pip installer; uv currently ignores hash
fragments for local wheels. Hosted Hatch supports both pip and uv.
Both modes pin the wheel SHA-256, preserve extras, markers, comments and
line endings, and record reversible document edits.

Hatch 0.x continues to use the requirements/pip backend. Existing lockfile
and requirements routing retains precedence over Hatchling's build marker.
A build backend alone does not change which existing pip inputs are wired.

Hatch 1.17+ locked environments (`lock-envs = true`, an environment's
`locked = true` or `lock-filename`) write a `pylock.toml` /
`pylock.<env>.toml` that Hatch derives from pyproject and regenerates on the
next sync whenever the dependency hash changes (#479). Such a lock is not an
install source of its own: hosted mode wires the Hatch declarations as well
as the lock (warning `redirect_hatch_lock_regenerated`; run `hatch dep lock`
to refresh the lock, as `hatch dep lock --check` reports it stale until
then), and vendored mode routes the project to the Hatch lane, whose
pip-installer requirement refuses the uv installer locked environments use.
A `pylock.toml` in a Hatch project without locked environments (`uv export`,
`pip lock`) is still wired as a standalone lock.

A range, transitive-only declaration, dynamic dependency metadata, custom
environment plugin, source table or conditional override is refused before
writing. So is a project-table pin of a package with a url, path, git or
workspace entry in `[tool.uv.sources]` when an environment uses the uv
installer: uv applies that source over the hosted reference (#673). Use agent mode (`scan --mode agent` + `socket-patch apply` in CI) for these shapes. Hosted PEP 735 groups are
supported; vendored groups are refused because Hatch does not expand
`{root:uri}` within dependency groups. Vendoring a member of a Hatch 1.16+
workspace is refused the same way when a workspace environment, declared
in a `pyproject.toml` or `hatch.toml` of an ancestor or of another project
in the same checkout (a root may list a sibling through `../`), lists the
member and the package is one of the member's static `[project]`
dependencies or optional dependencies. Hatch reads those strings raw, and
which extras it installs depends on the whole workspace (member
`features`, `<member>[extra]` references from the root, environments,
templates, dependency groups and other members), so every optional
dependency of a listed member is treated as installed; hosted and agent
mode are unaffected (#505). Unknown direct sources require an
explicit revert before patching. A hosted scan re-pins socket-patch's own
earlier hosted reference (same package and version on the patch server)
when the grant rotates or a newer patch supersedes it. A vendored scan
re-vendors socket-patch's own earlier vendored reference to a newer patch
of the same release when the vendor ledger still records it: the older
entry's wiring is reverted and the new wheel is wired in its place, so
`vendor --revert` still restores the original declaration.

Repeated vendored scans compare the declared source with the committed
artifact path and digest, and verify an existing wheel's bytes. Missing
wheels may be rebuilt only against that recorded pin. Ledgerless direct
references and drifted sources are refused. Concurrent manifest edits and
symlinks are also refused. Each project patch records shared ownership of
the direct-reference permission. Selective and preserved rollback retain the setting while any
project direct reference remains, and restore its original value after the
last reference is unwired.

Existing environments: Hatch keeps a project's environments out of tree
(`<data dir>/env/virtual/<project>/<id>/<env>`, or `HATCH_DATA_DIR`,
`[dirs.env] virtual`, an env's `path`; Hatch 1.0-1.5 use
`<project>-<id>/<env>`), and on the next `hatch run` its pip installer (and
uv before Hatch 1.16) keeps the release already installed there. A project
with no `[project]` table (a `hatch.toml` alone, or a `pyproject.toml` that
only configures environments) is stored under its directory's name, or
under `<id>-unmanaged` by Hatch 1.8 and 1.9 for the `pyproject.toml`. From
a shared `~/.virtualenvs` the directory's name is taken only for a project
that configures Hatch. Socket
Patch finds those environments itself: a hosted scan warns
`redirect_pypi_stale_install`, a vendored one `pypi_hatch_stale_install`,
both naming `hatch env remove <env>` / `hatch env prune`; hosted `vex`
does not attest over a stale env, and vendored `vex` discloses it with
`vendored_tree_out_of_sync`. Agent mode crawls the same environments.

Focused Rust checks:

```sh
cargo test --locked -p socket-patch-core --lib hatch
# real Hatch, existing envs (needs uv + PyPI):
SOCKET_PATCH_HATCH_E2E_REQUIRED=1 cargo test -p socket-patch-cli --test e2e_vex_build -- hatch::hatch_existing_env --ignored
```

A companion harness on the Socket backend's side runs real released Hatch binaries, actual CLI
scans, fresh native installs, installed patch-file hash verification,
wrong-digest rejection, repeated scans and rollback on Linux and Windows.
It also feeds captured manifests through the real SBOM pipeline and seeded
metadata service.
