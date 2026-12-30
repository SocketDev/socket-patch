# The uv reinstall remedy in a uv workspace (entry 12-30 09Z, L1606)

`pypi_reinstall_required` prints `uv sync --reinstall-package <name>`
for a uv project. The 12-30 07Z entry left "in a uv workspace" read and
not run: at a workspace root whose own project does not depend on the
package, uv's sync is exact and that command uninstalls the member and
the package.

`rows.sh <work-dir> <cli> <port>` (a fresh work dir; `../pypi/pyapi.py
<port> <log> <six wheel> six 1.16.0 six.py` running): a root `app` with
no dependency and a member `lib` on `six==1.16.0`, `uv sync
--all-packages`, a hosted scan, the undo, then the remedy three ways.

On 585a105, uv 0.11.32: the state the remedy is printed for cannot be
made. `scan --mode hosted` at the root exits 0, writes nothing and warns
`redirect_uv_project_unsupported`; `scan --mode vendored` exits 1 with
`pypi_uv_workspace_unsupported` and writes nothing; from the member
directory (the root's venv in place) hosted refuses with
`redirect_workspace_lockfile_elsewhere` and vendored with "Cannot vendor
… is a member of the uv workspace", and neither writes.
`docs/testing/uv-compatibility.md` says all four refusals. So the three remedy rows ran on the upstream six: the
bare command removes `lib` and six, `--all-packages` and `--package lib`
reinstall six. If a uv workspace is ever wired, the remedy needs the
project's own sync flags.
