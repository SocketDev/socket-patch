# A text rewriter against the tool's own parser

A hosted scan edits a manifest that a person or a generator wrote. These
rows give the rewriter the same declaration in many real spellings and ask
the tool's own parser what the file says before and after (entry
12-18 23Z). Both run on a bench fixture (`../bench/README.md`: `ROWS_HOME`
with `sp-main` and `fx/<pm>.serve.log`); the bench's API serves the patched
gem and the patched wheel, so a rewritten line can be installed too.

- `gem/variants.py <Gemfile> <gem> <outdir>`: 45 Gemfiles, one per shape
  of the patched gem's declaration. `gem/row.sh <name> <Gemfile> [mode]`:
  the scan's envelope, the Gemfile diff, `ruby -c`, and what
  `Bundler::Dsl` reads from the file before and after (`gem/dsl.rb`: each
  dependency's requirement, groups, platforms, `require` and source). A
  good row changes the source of one dependency and nothing else.
- `req/variants.py <requirements.txt> <name> <outdir>`: 41 overlays of a
  pip-compile file, one per shape of the patched pin. `req/row.sh <name>
  <overlay dir> [mode]`: the envelope, the file diff, and what pip's
  requirements parser reads before and after (`req/oracle.py`: specifier,
  URL, extras, markers, hash count, constraint flag). Then give the
  rewritten line to pip itself: `pip install --dry-run --no-deps -r`.
- `constraint/rows.sh <work-dir> <cli> [mode...]`: a pin beside a
  constraints file, with and without hashes there, in ten layouts; real
  pip installs each file before the scan and after it (`../pypi/pyapi.py`,
  a patched idna 3.6). 12-19 01Z: hosted passes all ten; vendored writes
  an unhashed path line where only the constraints file holds hashes, and
  pip 26.1 and later then fail in hash-checking mode. That is #2357.
- `platform/`: the gem platform port against RubyGems. Append `rows.rs`
  to `formats/gem/platform.rs`, run it over every pair of `names.txt`,
  and diff with `ruby plat.rb <pairs>` (again after
  `require "bundler/rubygems_ext"`).

Take the patched package from a first scan's `applied` event. Vendored
mode cannot run on the bench (no prebuilt artifact), and uv gets a 599
from the bench's API for the requests it makes before a download.
