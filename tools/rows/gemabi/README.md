# Two Rubies' trees in one bundle path (entry 12-28 03Z)

A Ruby upgrade leaves `vendor/bundle/ruby/<old ABI>/` beside the tree the
running Ruby installs into. `rows.sh <work-dir> <cli> <both|stale|staleonly>`
makes the old tree by copying the one this Ruby's Bundler wrote (a
pure-Ruby gem, `colorize`; no second Ruby is installed here), then runs
`scan --mode agent --yes`, `apply --check`, `vex` and `rollback` against
`../cargovendor/cargoapi.py`, printing each copy's bytes and what
`bundle exec ruby` loads.

- `both`: both trees hold the patched release (0.8.1).
- `stale`: the old tree holds 0.8.1, the lock and the running tree 1.1.0.
- `staleonly`: `stale` with the old tree's gemspec deleted.

On 585a105, Ruby 3.3.6 and Bundler 4.0.18: `both` patches and restores
both copies, the check is in sync and `vex` attests; `stale` and
`staleonly` ask about the locked release alone and write nothing.
