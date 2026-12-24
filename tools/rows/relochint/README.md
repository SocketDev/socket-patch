# The hosted Composer next step, followed to the letter

`rows.sh <work-dir> <cli> <lib|plugin>` installs one package with the real
`composer` (2.8.12 here, `composer/installers` 2.4.0 from Packagist), pins it
with `scan --mode hosted`, publishes a newer patch, and each time does what
the printed next step says: remove the directory it names, `composer
install`. Then a second scan, and the directory the package is really in
removed. `lib` is a library under `vendor/` (the control); `plugin` is a
`wordpress-plugin` that `installer-paths` puts at `web/app/plugins/plugin`.
`NOSOURCE=1` starts the lock entry with a dist alone.

`capi_zip.py` is `composer/capi.py` plus three things the rows need:
`CAPI_ZIP` (the archive a GET of the patch URL answers, and whose sha1 the
reference carries), `CAPI_BEFORE` / `CAPI_AFTER` (the record's hashes are the
git blob sha256 of these files, so `vex` can attest), and `CAPI_ALSO=<seed>`
(an older patch stays granted while a lock still pins it; without it the
scan reports the old uuid as no longer published).

The rows of #3079 (entry 12-24 15Z): for `plugin` the step names
`vendor/acme/plugin`, which does not exist; `composer install` prints
"Nothing to install, update or remove" and asks for no archive, the
installed file keeps the older patch (or none, with `NOSOURCE=1`), and
`vex` exits 1. With a `source` the first pin needs no directory: Composer 2
sees the source reference change and reinstalls by itself.

A `rollback` of these projects is refused by design: the inline `package`
repository's entry does not record Packagist as its origin.
