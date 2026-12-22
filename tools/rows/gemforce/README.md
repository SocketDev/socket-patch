# A gem's own `force_ruby_platform: true` on a `ruby`-only lock

For a gem a lock names as its ruby gem alone, socket-patch takes Bundler's
`force_ruby_platform` setting, or one unconditional `force_ruby_platform:
true` on the gem, as proof that Bundler loads the ruby gem and no
precompiled build beside it (#2811, #2894). Bundler 2.3.18 to 2.4.21 accept
the option and do not apply it to such a lock (#3048).

- `mkindex.sh <dir> <port>`: `demoplat` 1.0.0 as a ruby gem and as an
  `x86_64-linux` build, and `wrapper` 1.0.0 that depends on it, on a local
  compact index (`http://127.0.0.1:<port>`). Prints the server's pid.
- `rows.sh <cli> <work-dir> <source-url> [row ...]`: agent mode. Both
  builds are installed in `vendor/bundle`, the ruby gem holds the patch and
  the prebuild the original bytes. A row forces the ruby platform one way
  (`local`, `env`, `global`, `gem`, `gem+wrapper-first`, `gem-in-group`,
  `gem-computed`, …; the header lists them) or not (`none`, and the rows
  where a higher tier says false). Per row: `apply --check`, `vex`, and the
  build `bundle exec ruby` loads. `ROW_BUNDLER=<version>` installs and runs
  that Bundler; `ROW_LOCK=remove` makes the lock by removing the platform
  from a full lock (Bundler 2.3 leaves the platform build listed then, and
  nothing is vouched for).
- `hosted.sh <cli> <work-dir> <source-url> <service-url> [none|local|gem]`:
  the hosted flow with the prebuild alone installed: `scan --mode hosted
  --yes`, `bundle install`, the build the app loads, `vex`, and a rescan
  with `--vex`. The service is the repository's stand-in:
  `ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb demoplat
  1.0.0 <uuid> <work> SOCKET_PATCHED`, with `<work>/upstream-demoplat-1.0.0.gem`
  copied there first from `<dir>/repo/gems/` (the stand-in then does not ask
  rubygems.org). `GEM=nokogiri VER=1.18.10` with `https://rubygems.org` and a
  stand-in started for `nokogiri 1.18.10` runs the real gem: on a Bundler
  that ignores the option only the prebuild is ever installed, so nothing
  compiles.

On 585a105 (12-22 11Z), 21 rows on Bundler 4.0.18: `vex` attests only
where Bundler loads the patched ruby gem, and withholds in two rows where
it does too (`gem-in-group`, `gem-twice`). The `local` row is right on
2.2.33, 2.3.17, 2.3.18, 2.3.27, 2.4.0, 2.4.22 and 2.5.22 as well. The `gem` row: 2.3.17 refuses the Gemfile; 2.3.18,
2.3.27, 2.4.0 to 2.4.3, 2.4.6, 2.4.10, 2.4.13 and 2.4.19 to 2.4.21 load the
prebuild while `apply --check` passes and `vex` attests; 2.4.22, 2.5.22 and
4.0.18 load the ruby gem. Hosted, `gem` row, Bundler 2.3.27 and 2.4.21 (and
real nokogiri on 2.3.27): the scan says `applied` with no stale-install
warning, `bundle install` keeps the prebuild, `scan --vex` writes
`not_affected`, the app loads the upstream build; the `none` row warns
`redirect_gem_stale_install` and omits the gem.

The red test is in `entries/refactor/20261222T112916Z.patch`.
