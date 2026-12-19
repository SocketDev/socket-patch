# A Gemfile line socket-patch wrote, after a formatter or a hand edit

A hosted scan appends `source: "<registry>"` to a `gem` call and a vendored
scan `path: ".socket/vendor/gem/<uuid>/<name>-<version>"`. Both lines are
long, so a formatter rewraps them. These rows give each later command the
rewrapped file (entry 12-19 05Z; #2981, #2982).

Hosted, on the bench (`../update/README.md`: `KEEP=1 wdt.sh bundler <api>
<patch>` with `BENCH_B`, then work inside `$W/bundler`):

- `variants.py <pinned Gemfile> <gem> <outdir>`: 22 spellings of the
  pinned line (wraps after each comma, after the `source:` key, in
  parentheses, single quotes, `=>`, a comment, `require:` before and
  after, a backslash, a `group`, a `source` block, a modifier, tabs, CRLF).
  Add a formatter's own output as `variants/<name>.Gemfile`:
  `stree write` (syntax_tree 6.3.0) and `rubocop -a` (1.93.0) install with
  `GEM_HOME=<dir> gem install syntax_tree rubocop`.
- `gemreg.py <port> w0/project/Gemfile.lock`: the compact index the undo
  restores a lock entry from (`GEMREG=<port>` for `rows.sh`).
- `rows.sh <variant>...`: for each, a rescan, a newer patch, the pin
  withdrawn and replaced, and `rollback`; the envelope, the Gemfile diff,
  the lock and the installed gem against the reference tree, and what
  `Bundler::Dsl` reads before and after (`../shapes/gem/dsl.rb`).
- `blockrows.sh`: the pin as a `source "<registry>" do … end` block whose
  `gem` line carries five requirements; the lock entry and a frozen
  install before and after a rescan. Do not `bundle lock` the bench
  project: its gems are synthetic and the lock comes back wrong.

Vendored and transitive gems, with the repository's stand-in service
(`tests/nokogiri/patch_service.rb`) and real gems from rubygems.org:

- `svc.rb <patch_service.rb> <name> <version> <uuid> <work> <mark>`: one
  pure-Ruby gem that has a `lib/<name>.rb`; prints its URL. The CLI takes
  `--api-url <url> --org nokogiri-e2e --api-token fake --patch-server-url
  <url>`. A second instance under another uuid and mark is a newer patch.
- `vrows.sh <project> <url> <purl>`: the project is a git checkout whose
  first commit is the pre-scan state and whose head is the vendored state
  after the formatter. A rescan, `vendor --check`, `vex` and the three
  undos, each in a fresh copy.

12-19 05Z: every spelling Bundler reads as the same declaration passes,
except a break after the `source:` or `path:` key (syntax_tree writes it
for any value that does not fit the line): #2981. A block whose `gem` line
is not the exact pin gets its lock entry rewritten by a rescan: #2982.
