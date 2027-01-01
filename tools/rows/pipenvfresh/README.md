# pipenvfresh: the project `pipenv install <pkg>` makes in an empty directory (#3160; entry 01-01 13Z)

`[PV=<release>] [SHAPE=empty|pipfile] [UPSTREAM_WHEEL=<six wheel>] rows.sh
<work> <cli> <port> <hosted|vendored>`, with `../pypi/pyapi.py <port>
<log> <six wheel> six 1.16.0 six.py` running. No `rm -rf`: each run makes
a directory of its own under `<work>`.

The fixture is the tool's own first command, not a hand-written manifest:
`pipenv install six==1.16.0` in an empty directory (`SHAPE=pipfile`
writes a `Pipfile` with a source and no package first, as the Rust suites
do). Then the scan under `--json` (exit, status, every code), fresh clones
(`pipenv sync`, `install --deploy`, `verify`), the pin's sha256 zeroed in
the lock, the committed wheel swapped for the registry's
(`UPSTREAM_WHEEL`, vendored), and the undo against the commit before the
scan.

On 585a105 (01-01 13Z):

- What the command writes: `Pipfile` and `Pipfile.lock` on 2026.20.3;
  `pyproject.toml` and `pylock.toml` on 2027.0.0 to 2027.0.3. With a
  `Pipfile` there first, 2027.0.3 keeps the `Pipfile` shape.
- That is the red nightly of #3160: the docker test
  `pipenv_vendor_fresh_checkout_install_and_revert` starts from an empty
  directory with an unpinned Pipenv (2027.0.1 in the failed job's log), so
  it vendors a `pylock.toml` project and the `Pipfile.lock` lane's
  `vendor_integrity_unverified` never fires.
- The new shape, vendored (2027.0.0, 2027.0.2, 2027.0.3) and hosted
  (2027.0.3): fresh installs hold the patched six, `verify` passes, a
  zeroed hash and a swapped wheel are refused, `vendor --revert` is
  byte-exact. The hosted undo refuses a one-package `pylock.toml` and
  names `git checkout -- pylock.toml` (by design: no sibling package shows
  the writer's artifact fields).
- `SHAPE=pipfile` on 2027.0.3, vendored: the three codes of 2026.20.3;
  `install --deploy` in the fresh clone exits 1 (#3152), `sync` exits 0;
  a zeroed hash and a swapped wheel are refused on 2026.20.3 and 2027.0.3
  alike (#3053).
- Pipenv 2027.0.3 against 2027.0.2: the diff is `_explicit_local_path`
  (a bare file name becomes `./<name>`); `../toolrelease/pipenv_row.sh`
  prints the same lines on both, hosted and vendored.

A nightly job's log: `R/actions/runs/<run>/jobs?per_page=100&page=N`
(the docker jobs were on page 3 of 246 jobs), then
`R/actions/jobs/<id>/logs`; the image build prints `pipenv, version`.
