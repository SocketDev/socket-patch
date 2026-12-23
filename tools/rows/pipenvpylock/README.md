# A Pipenv `use_pylock = true` project across Pipenv 2026 releases

Pipenv writes `pylock.toml` beside `Pipfile.lock` when the Pipfile says
`[pipenv] use_pylock = true`, and its spelling of that file changed three
times in 2026 (`uvx pipenv==<v> lock` of one Pipfile):

- up to 2026.10: `environments = []`, wheels named after the `Pipfile.lock`
  hashes at `https://pypi.org/simple/<name>/…` (no installer can fetch them);
- 2026.11 to 2026.13: PyPI's real files, `{name, url, hashes}`, an `sdist`,
  a `'default' in dependency_groups` marker;
- 2026.14: no `environments`, each file's `size` and its `upload-time` in
  microseconds. uv 0.13.5 and 0.14.0 install this file; uv 0.11.32 exits 0
  and installs nothing from it, patched or not.

Every release spells an inline table `{name = …}`, with no space inside
the braces.

- `mk.sh <scratch> <version> [p|p2]`: a project locked and installed by the
  Pipenv the repository's suite bootstrapped. Run the suite once first:
  `SOCKET_PATCH_PIPENV_E2E_VERSIONS=<v> … e2e_vex_build pipenv:: --ignored`.
  Its bootstrap pins `setuptools==69.5.1`, which Pipenv 2026.12 and later
  refuse (`setuptools>=84.1.0`): a local edit of the pin in
  `tests/e2e_vex_build/pipenv.rs` (not pushed) lets 2026.14.3 start, and
  the pylock test then needs uv 0.13 or later first on `PATH`.
- `pylockrow.sh <scratch> <version> <hosted|vendored>` (`PROJ=p2`, `UVBIN`;
  `../pypi/pyapi.py 8473 <log> <six wheel> six 1.16.0 six.py` running): the
  scan, three fresh installs of the committed state (`pipenv install
  --deploy`, pip 26.2.2 and uv on `pylock.toml`), `vex`, the undo.
- `afterrow.sh <scratch> <version> <hosted|vendored>`: after the scan,
  `pipenv sync`, `install`, `lock`, `install --skip-lock`, `update
  --outdated` and `requirements` in a fresh checkout, and what each leaves.
- `dialects.sh <work-dir> <cli> <version>...`: the lock of each release,
  then a hosted scan and each undo inside `git init` (#3035).

12-21 on 585a105, Pipenv 2026.14.3 beside 2026.8.0: every install of the
scanned state holds the patched six, in both modes; `pipenv lock` drops the
pin from both locks, as the compatibility document says. A hosted undo of
the one-dependency project is refused with a `git checkout` remedy that
works. With a second package in the lock the undo exits 0 and leaves
`pylock.toml` modified: #3035.

`hostedrow.sh <work> <cli> <port>` (entry 12-23 13Z): a plain `Pipfile`
project locked and synced by Pipenv `$PV` (default 2026.14.4), a hosted
scan against `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py`,
then `pipenv sync`, `install --deploy` and `verify`, each into a new venv,
`requirements --hash`, `rollback` and a last sync. On 585a105 every
install exits 0 on the patched six, the lock comes back byte for byte and
the last sync installs the upstream one.
