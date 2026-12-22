# A `vendor/bundle` that no Bundler setting names

A project that once installed into `vendor/bundle` keeps the directory
after the `path` setting goes. Bundler then installs into and loads from
the gem home (`Bundler::Settings#path`: `vendor/bundle` only under a
truthy `deployment`). socket-patch reads a store under the default root as
the project's only gem home (#2998, a decision; #915 fixed the class for
`path.system`).

- `row.sh <work-dir> <cli> <layout>`: real `rack` 3.2.9, a gem home of
  the row's own, a hand-written agent record staged from the copy Bundler
  loads; then `apply --offline`, `apply --check`, `vex`, and which build
  `bundle exec ruby` runs. Layouts: `unset` (`bundle config unset --local
  path`), `noconfig` (`.bundle/` deleted), `appconfig`
  (`BUNDLE_APP_CONFIG` names another directory); controls `nodir`,
  `system` (`path.system true`), `path`, `envpath` (`BUNDLE_PATH` names a
  third home). `BUNDLER_VERSION=2.5.22` runs it on that Bundler.
- `hosted.sh <work-dir> <cli> <url> <layout>`: the same project through
  `scan --mode hosted --yes` against the repository's stand-in
  (`ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb rack
  3.2.9 <uuid> <work> '<mark>'` prints `<url>`), then a frozen install,
  the build Bundler loads, `vex` and a rescan. Layouts `unset`, `nodir`,
  `path`, `other` (`path` = `vendor/gems`).

12-19 23Z: `unset`, `noconfig` and `appconfig` end with `1 of 1 targeted
patch applied`, `Patches are in sync` and a `not_affected` statement while
the app runs the unpatched gem; hosted `unset` says the installed gems
already hold the patched builds. The hosted scan lists 1 gem under `path`
and 18 under `other`: the default root also hides the Ruby install's own
gems (not run further).

- `defaulthome.sh <work-dir> <cli> bundle|gems`: the same project under
  `path = vendor/bundle` and `path = vendor/gems`, with a record for
  `rack` and for the Bundler that runs (its only copy is in the Ruby
  install's gem home). Dry runs only.

12-20 01Z (L1009): under `vendor/bundle` Bundler's copy is "not found on
disk" and omitted from VEX as not installed; under `vendor/gems` it can be
patched. The contract says so ("Copy classes"); a comment on #2998. A
default gem the lock names is fetched into the path under both.

- `outside.sh <work-dir> <cli> outside|outside-alone|inside`: a
  `.bundle/config` path outside the project (refused as a write root, read
  for verification) while the row's `GEM_HOME` holds the same `rack`
  release; `outside-alone` leaves the gem home without it, `inside` is the
  control (`vendor/gems`).

12-22 03Z (L1131): clean. `apply` patches neither copy, names the refused
path and `BUNDLE_PATH` as the remedy, exit 0; `apply --check` exits 1
(`an installed copy is still unpatched`), `vex` omits as `not_applied`.
The gem home's copy is never written. `apply --check` ends with "Run
`socket-patch apply` to regenerate them", which does nothing there.
