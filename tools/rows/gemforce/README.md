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

- `shapes.sh <cli> <work-dir> <source-url> [row ...]`: the agent rows of
  `rows.sh` for the other ways a project states the option (#3049): a file
  loaded with `eval_gemfile` (plainly, inside `if`, `unless`, `case`,
  `platforms`, `install_if` or `group`, behind `cond &&`, under a modifier,
  one load further on), `gems.rb`, a second manifest named by
  `BUNDLE_GEMFILE`, and Ruby that does not run the line (a condition
  continued from the line before, a brace block, a block comment,
  `__END__`, a method or a lambda never called). `wrapper` is in every
  manifest, so where Ruby does not run the declaration the gem still loads
  as a dependency. The condition is `ENV["ROW_MUSL"]`, unset.
- `condecl.sh <cli> <work-dir> <source-url> <service-url> [row ...]`
  (`MODE=vendored` for the vendored scan): a gem declared only where a
  condition holds, in the `Gemfile` (`in-file-if`, `in-file-modifier`) or in
  a loaded file (`evalfile-if`, `evalfile-modifier`, `evalfile-platforms`,
  `evalfile`), locked as `wrapper`'s dependency. The scan, what it wrote,
  and Bundler with the condition false and true, before and after (#3049).
- `hosted.sh` also takes `wrapper-only`, `evalfile` and `evalfile-if`.

On 585a105 (12-22 13Z), Bundler 4.0.18: of 36 `shapes.sh` layouts 13 attest
(`apply --check` exit 0, `vex` `not_affected`) while Bundler loads the
unpatched prebuild: the eight conditional loads and the five continued
conditions (`&&`, `&& \`, `and`, `||`, `or`); 23 are right. `condecl.sh`:
`evalfile-if` and `evalfile-modifier` get a second declaration in both modes
(exit 0), and `ROW_MUSL=1 bundle install` then exits 4 ("You cannot specify
the same gem twice coming from different sources"); the in-file rows and the
unconditional load are skipped or refused. With the reader fix of the 13Z
patch the 13 rows withhold.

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

The red test for #3048 is in `entries/refactor/20261222T112916Z.patch`; the
red tests and the reader fix for #3049 are in the 13Z patch.

- `undo.sh <cli> <condecl work-dir> <source-url> <service-url> <project dir>
  [undo ...]` (`MODE=vendored` for the vendored row): each undo on a copy of
  a `condecl.sh` project after its scan (`rollback`, `remove`,
  `rollback-offline`, `remove-offline`, `revert`, `check`), what is left of
  the scan against the `base` commit (tag it `base` first), and Bundler with
  the condition false and true.

On 585a105 (12-22 15Z), `evalfile-if`: hosted `rollback` and `remove`, and
vendored `rollback`, `remove` and `vendor --revert`, leave nothing of the
scan and Bundler installs under both values of the condition; `vendor
--check` passes on the scanned project (a comment on #3049). An offline
undo needs `--patch-server-url <service-url>` to know the stand-in's pins;
with it, hosted `rollback --offline` refuses and names `git checkout`.


- `lockcall.sh <cli> <work-dir> <source-url> <service-url> [row ...]`
  (`MODE=vendored`; `ROW_NOSTALE=1` removes the `Gemfile.lock` from before
  the call): Bundler 4's `lockfile "custom.lock"` call in the `Gemfile`
  (`in-gemfile`), in a file loaded by a literal path (`literal-load`) or by
  a path computed from `__dir__` (`computed-load`, `interp-load`,
  `expand-load`), and the computed load with no call (`computed-only`).
  The scan, what it wrote, a frozen install, what the app loads.
- `computed.sh <cli> <work-dir> <source-url> <service-url> [row ...]`: the
  other readers of a load under the same two spellings: a direct
  dependency declared in the loaded file (`decl-literal`,
  `decl-computed`), and a dual boot's `Gemfile.next` (`next-literal`,
  `next-computed`).

On 585a105 (12-22 17Z), Bundler 4.0.18: the call in the `Gemfile` or behind
a literal load is refused in both modes and nothing is written. Behind each
of the three computed spellings the hosted and the vendored scan exit 0 with
`applied`, write `Gemfile` and `Gemfile.lock` while Bundler reads
`custom.lock`, and a frozen install then exits 16; the hosted rollback
after a plain `bundle install` leaves `custom.lock` on the patch source (a
comment on #2991). `computed-only` is clean. With no `Gemfile.lock` the
computed rows skip with `redirect_gem_no_lockfile`; a frozen Bundler 4
install needs that file to exist, so a project that installs frozen has
both. `decl-computed` skips like `decl-literal`
(`redirect_gem_declaration_not_visible`); `next-computed` gives no
`redirect_gem_other_lock_out_of_date` (#2991 says so). The red test is in
`entries/refactor/20261222T171113Z.patch`.
