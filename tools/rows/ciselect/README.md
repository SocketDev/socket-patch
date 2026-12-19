# Which `#[ignore]`d tests does no CI row select?

- `ignored_tests.py <crate>/tests > ignored.tsv`: every `#[ignore]`d test
  of every integration suite, with its module path as libtest names it
  (a lexical scan that follows `mod x;` into a directory suite).
- `ci_selection.py <repo> ignored.tsv`: the matrix rows of `ci.yml` that
  name a `suite` (default filter `--ignored`), plus the invocations of the
  other workflows and scripts, listed by hand in `EXTRA` with their file.
  Prints, per suite, the tests no row's filter selects.

Reread `EXTRA` against the workflows before trusting a rerun: it is a
copy of what they said on 12-19.
