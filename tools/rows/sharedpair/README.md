# One project's files read from a second directory

A bare `scan` or `rollback` runs once per project directory. These rows
ask what happens when a second directory reads the files the first run
writes: through links to the manifest and lock (#3057; Bundler: #3039,
#3040), through a pip `-r` include (#3057's comment), or because the
package manager finds a file the scan created by looking upwards (#3058).

All take `<work-dir> <cli> <port>` first. The JavaScript rows need
`hapi.py <port> <log> has-flag@4.0.0` running, the Python rows
`pypi/pyapi.py <port> <log> <six-1.16.0 wheel> six 1.16.0 six.py`.

- `jsrow.sh … <npm|pnpm|yarn1|bun> <vendored|hosted>`: the pair in the
  root, `services/api/` holding links to both files. The scan, a frozen
  install with a cold cache in each directory (a warm npm cache finds the
  vendored tarball by its integrity and hides the failure), `vendor
  --check`, `vex`, `rollback`, what it left, the installs again.
- `pyrow.sh … <uv|pip> <vendored|hosted>`: the same for `pyproject.toml`
  with `uv.lock`, and for `requirements.txt`; a `.venv` per directory.
- `mirror.sh … <vendored|hosted>`: npm with the pair in `config/` and
  the links in the root.
- `pipinclude.sh … <vendored|hosted>`: `services/api/requirements.txt`
  is `-r ../../requirements.txt`; installs with real pip and `uv pip`.
- `pnpmbelow.sh … <vendored|hosted> [pnpm]`: a root pnpm project with a
  patch and an independent pnpm project in `tools/x` with none. Rows:
  before the scan, a hand-written root `pnpm-workspace.yaml` (the
  control), after the scan, after `rollback`. `[pnpm]` is the binary of
  another release (`npm i pnpm@<v>` in a directory of its own, then a
  two-line wrapper script). `BOTH=1` gives `tools/x` the patched package
  too.

12-23 07Z: links: every tool fails the same two ways (the table in
#3057). pnpm below: 10.5.0 to 10.34.10 by any pin and 9.15.9 with no pin
lose the install in `tools/x`; 9.15.9 and 10.4.1 with a pin get no file;
11.28.5 and 12.30.1 read the directory below as its own project. A root
`.npmrc` is not read from an npm project below (`npm config get
allow-remote` there is `undefined`).

- `berrybelow.sh <cli> <port> <work-dir> <hosted|vendored>`: `pnpmbelow.sh`
  on Yarn berry (`BERRY_JS=<yarn.js>`, `hapi.py` with `HAPI_BERRY`): what
  the scan changed in the root (`git status`), and
  `yarn install --immutable` in `tools/x` and in the root, before and
  after, each in a fresh copy with its own global folder.

12-23 11Z, Yarn 4.19.0: the scan changes `package.json` and `yarn.lock`
(and adds `.socket/` in vendored mode), no rc file; `tools/x` installs
before and after in both modes.

01-01 07Z on 585a105 (the entry of that hour):

- `[PV=2027.0.2] pipenvlock.sh <new work> <cli> <port> <vendored|hosted>
  [json]`: Pipenv, with a linked lock beside the directory's own
  manifest (`svc/Pipfile` a copy, `svc/Pipfile.lock -> ../Pipfile.lock`).
  `pipenv sync` in fresh clones of the root and of `svc` before the scan,
  after it and after the undo. With `json` the vendored scan exits 0 with
  `status: "success"` and the install in `svc` then fails: the comment of
  that hour on #3057. The mirror layout (`Pipfile.lock ->
  locks/Pipfile.lock`, then the refusal's remedy by hand in `locks/`) was
  run by hand; the commands are in that comment.
- `symcode.sh <new work> <cli> <port>`: the JSON code of a PyPI vendored
  refusal raised while wiring (#3157). A linked `requirements.txt` and a
  linked `uv.lock`: `failed` with `errorCode: apply_failed`, the tag in
  the message, and a leftover `vendor_prebuilt_downloaded` advisory. The
  uv project run from `locks/` refuses through the backend's other path
  and carries its tag as the `errorCode`. Needs `uv`.

01-01 17Z on 585a105 (the entry of that hour; #3157's "Not run" list
and #3161):

- `symcode2.sh <new work> <cli> <port> [get]`: `symcode.sh` for Poetry,
  PDM, a PEP 751 `pylock.toml` and a PEP 723 script lock, each beside a
  control; with `get`, `get pkg:pypi/six@1.16.0 --mode vendored`. All
  eight linked rows: `apply_failed`, the tag in the message, the
  advisory left.
- `symcargo.sh <new work> <cli> <port>`: the root `Cargo.toml` a link.
  `failed` with the tag as its `errorCode`. The control fails at the
  download: `../cargovendor/cargoapi.py` serves no crate.
- `symjs.sh <new work> <cli> <port>`: npm, pnpm, Yarn 1 and Bun with
  the lock a link (`../hapi.py <port> <log> has-flag@4.0.0`). A
  top-level error and a `failed` event with the tag, no artifact left.
- `[TAG=<x>] [API=<flags>] symrevert.sh <scanned control dir> <cli>
  <lock file> [undo command...]`: a copy of a vendored control of the
  scripts above, its lock moved to `locks/` and linked, committed, then
  the undo under `--json` (default `vendor --revert`; `rollback`;
  `remove <purl> --yes`; `vendor --revert --dry-run`). PyPI refuses
  (exit 1, everything kept). npm, pnpm, Yarn 1 and Bun exit 0, leave a
  regular file in the link's place, the target still naming the
  tarball, and delete the tarball: #3161. Capture `$?` before any
  command substitution: the first version of this script printed
  `exit 0` for every row.
