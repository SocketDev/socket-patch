# refmeta: a pin written from what the patch reference states, beside the same pin from the download

Rows for #2627 (entry 12-26 23Z). A grant may state the served tarball's own `package.json`
(`npmPackageJson`, with `integrity.sha1`) and the header block of the served wheel's `METADATA`
(`pypiWheelMetadata`). Hosted mode then pins a Yarn or uv lock without downloading the archive.
The contract: "When the reference matches a readable archive, both paths write the same lock bytes."

`../hapi.py` and `../pypi/pyapi.py` state those fields when asked (`HAPI_REF`, `HAPI_REF_FILE`,
`PYAPI_REF`, `PYAPI_REF_FILE`; their headers list the values). With the `_FILE` form one running
server answers both ways for the same archives. Do not restart `hapi.py` between a scan and an
install: each start gzips the tarballs again, and the pins of the earlier start no longer match.

- `refrow.sh <label> <project> <none|1|nosha1|bom|big|number|text:...> [scan flags]`: a hosted scan
  of a fresh copy of a Yarn project (no `node_modules`, `git init`). Prints the status, the events,
  the warning codes, how many tarballs the scan requested, and a digest of `yarn.lock` and
  `package.json`. `RM` is the work directory (it holds `ref.flag` and `hapi.log`), `SP_BIN` the CLI.
- `pyrefrow.sh <wheel> <name> <version> <member>`: one real wheel through a uv project, pinned
  with and without the stated metadata; whether both wrote the same bytes; then real
  `uv lock --check` and `uv sync --locked` over the result.
- `../parity/par.py <label> <project> 18431` with `ref.flag` set either way: the disk scan beside
  the in-memory engine.

The projects of the entry: `yarn install` (1.22.22) and Yarn 4.19.0 (`nodeLinker: node-modules`,
`enableGlobalCache: false`, `unsafeHttpWhitelist: ["127.0.0.1"]`) over `ms` 2.1.3, `mkdirp` 0.5.6,
`semver` 7.6.3, `debug` 4.3.4, `ws` 8.17.1, `bufferutil` 4.0.8, `@isaacs/cliui` 8.0.2, `esbuild`
0.21.5, `node-fetch` 2.7.0, `uuid` 8.3.2, `@babel/parser` 7.20.0, `rimraf` 3.0.2, `react-dom`
18.2.0, `chalk` 4.1.2, `chokidar` 3.6.0, `styled-jsx` 5.1.1, with `fsevents` 2.3.3 and
`@esbuild/linux-x64` 0.21.5 patched below them. The wheels: `requests` 2.32.3, `urllib3` 1.26.18,
`pyOpenSSL` 24.1.0, `httpx` 0.27.0, `ipython` 8.12.3, `pytz` 2017.2 and the cp312 manylinux wheels
of `black` 24.4.2 and `SQLAlchemy` 2.0.30 (`pip download --no-deps --only-binary :all:`).

On `main` (585a105): every pair is the same bytes; the stated run requests no archive; a classic
pin with no stated sha1 downloads; a stated text that is too big, no string, no JSON object or
empty downloads and writes the same lock; one behind a byte order mark is read. Yarn 1's frozen
and plain installs and Yarn 4's immutable install pass; `uv lock --check` and `uv sync --locked`
pass and install the patched file. The two platform wheels are skipped on both paths
(`redirect_pypi_platform_wheel`). Yarn 4 drops the `checksum:` line of the pinned
`@esbuild/linux-x64` entry on its next install: that is #2654.
