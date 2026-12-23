# Hosted Composer rows with the real `composer`

A stand-in for the patch service for one Composer package, and a runner
for the built binary. The rows edit the lock only: the patched zip is never
fetched, so `composer update --no-install` is the real tool's half.

- `capi.py <port> <vendor/name@version>`: the org API for one package.
  `CAPI_SEED=<n>` another patch (uuid) of the release, `CAPI_WITHDRAWN=<seed>`
  that seed's uuid answers `withdrawn`, `CAPI_NONE=1` no patch on offer and
  the uuid `withdrawn`. Restart it on the same port for the next state.
- `run.sh <label> <project> <subcommand and flags>`: the binary
  (`$ROWS_HOME/sp-main`) against the stand-in on `$PORT`, `--json --yes`.
  Prints the exit code, the events and every warning.

The project of entry 12-17 11Z: `composer.json` requires
`monolog/monolog` 3.5.0 and redeclares `https://repo.packagist.org` with
`options`; `composer update --no-install --ignore-platform-reqs` writes the
lock. A scan discovers the package from a hand-written
`vendor/composer/installed.json` (name, version, `version_normalized`) and
an empty `vendor/monolog/monolog/`.

A `composer` repository that serves its own dists (the case where Composer
does record `transport-options`): a directory with a `packages.json` whose
dist URLs start with the server's address, behind
`python3 -m http.server`, and `"config": {"secure-http": false}` with
`{"packagist.org": false}` in the project.

`lockoff.sh <work-dir> <cli>`: Composer's `config.lock: false` beside a
`composer.lock` left in the tree (#3004, entry 12-20 05Z). Real Composer
prints "./composer.lock is present but ignored as the "lock" config option
is disabled" and resolves from Packagist. The hosted scan pins that lock
and says to reinstall; the stand-in then sees no request for the archive
(`CAPI_LOG`), and `vex` on a checkout with no `vendor/` attests. The
control without the setting asks the stand-in once.

A real install of a package here (from the register's notes, moved 12-23):
Composer clones a package, and its dist download is refused. Install a
`file://` zip made by `git archive` at the locked reference instead.
