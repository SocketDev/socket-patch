# A dependency from a git fork that keeps the registry's name and version

Rows for #3115 and the comment on #3114 (entry 12-28 01Z). Each project
takes one dependency from a local git repository made from the published
package: `same` holds the published bytes, `changed` one line more in the
patched file, `registry` is the control (the registry copy, edited by hand).
Every script refuses a work directory that exists.

Agent mode, against `../cargovendor/cargoapi.py` (one patch, blobs inline):

- `npmrow.sh <dir> <cli> <same|changed|registry> [npm|pnpm|yarn1|bun]`:
  `left-pad@1.3.0`; the scan, `apply`, `apply --check`, `vex`, `rollback`.
- `pyrow.sh <dir> <cli> <same|changed|registry> [pip|uv]`: `six==1.16.0`
  from `git+file://` (the install writes a `direct_url.json`). pip's
  project names no product, so its `vex` row passes `--product`.
- `composerrow.sh <dir> <cli> <same|changed|registry>`: `psr/log` 3.0.0
  from a `vcs` repository; Composer installs it as a git checkout.
- `composerafter.sh <dir> <cli> <vcs|prefer-source|dist>`: what Composer
  does next to a patched source checkout (`require`, `update`,
  `reinstall`, `remove`, each on a fresh copy, `--no-interaction`). That
  is #2387's second half. `prefer-source` clones Packagist's own remote;
  `dist` is the control.

Hosted and vendored mode, against `../hapi.py`:

- `npmmodes.sh <dir> <cli> <same|changed> <npm|pnpm|yarn1|bun>`: both
  scans, `vex`, and the tool's frozen install in a fresh checkout, with
  whose bytes that install holds.
- `pnpmonly.sh <dir> <cli> <git|tarball|dir|url> [pnpm|npm|yarn1]`: the
  only copy of the release is not the registry's; the vendored scan, the
  remedy it prints, the scan again, `--dry-run --json`, the hosted scan.
  The `url` shape starts a file server on `FPORT` and stops it by pid.

Give each run its own `PORT`. Yarn 1's hosted row warns about a missing
sha1 first: start `hapi.py` with `HAPI_REF=1` to get past it.
