# A gemspec development dependency on a vendored gem (#985, #2644)

`rows.sh <new work> <cli> <repo> <tools/rows> <bundler version>
[shape:devreq ...]`: a gem's own project (`gemspec` in the Gemfile) whose
gemspec declares a development dependency on `rack` 2.2.3. Shapes:
`above` (the `gem "rack"` line above `gemspec`), `below`,
`none-in-gemfile`; devreq: `tilde` (`~> 2.2`), `exact` (`= 2.2.3`),
`none`. Each row: `bundle install`, the vendored scan against
`../wrapgem/svc.rb`, then a fresh clone installed under
`BUNDLE_FROZEN=true` and under `BUNDLE_DEPLOYMENT=true`, and which copy
Bundler loads. It installs the named Bundler into its own gem home.

`forced.sh <work of a finished run> <bundler version>`: the pair the scan
refuses to write, made by hand from the `above:tilde` row's vendored copy
(the path gem below `gemspec`), locked unfrozen, then installed frozen.

12-31 17Z on 585a105, Bundler 4.0.18 and 4.1.4: `below:tilde` is refused
(`gemfile_declaration_not_editable`, exit 1) and the project installs as
before; `above:tilde`, `below:exact`, `below:none`, `above:none` are
vendored and install frozen with the patched gem; the forced pair locks
as `rack (~> 2.2, = 2.2.3)!` and its frozen install exits 16 ("the
gemspecs for path gems changed").
