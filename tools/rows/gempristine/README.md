# The `gem pristine` remedy, followed with real RubyGems (#3138; entry 12-30 07Z)

`native_extension_restore_failed` and eight more messages of
`patch/gem_ext.rs` print `gem pristine <gem> --extensions` (a precompiled
gem: `gem pristine <gem>`). RubyGems looks in its own gem path and does
not read Bundler's settings.

`rows.sh <work-dir> <cli> <../stage.py> [layout ...]` (a fresh work dir
per run; nothing is deleted): real `bcrypt` 3.1.20 in a Bundler project,
an agent record that appends a line to a C source, `apply --offline`, the
backup of the original build moved away, `rollback` with no compiler on
`PATH` (the refusal), then the remedy. Layouts: `home` (no Bundler path),
`path` (`vendor/bundle`), `deploy` (`deployment true`), `envpath`
(`BUNDLE_PATH`). `REMEDIES` (default `gem bundle`): `gem` the command as
printed, `bundle` `bundle pristine bcrypt`, `exec` the printed command
under `bundle exec`, `twohomes` the printed command where the gem home
holds its own copy of the release.

On 585a105, Ruby 3.3.6, RubyGems 3.5.22, Bundler 4.0.18:

- `home`: both commands restore the original build.
- `path`, `deploy`, `envpath`: the printed command exits 1 (`Failed to
  find gems ["bcrypt"] >= 0`) and the patched build stays loaded;
  `bundle pristine bcrypt` restores it.
- `twohomes`: the printed command exits 0 over the gem home's copy; the
  project's copy keeps the patched build.
- `exec`: exit 1, and the copy is left with no extension until
  `bundle install`.
- `rollback` again with a compiler exits 0 in every row and the original
  build loads.
