# gemowned: a nested project's own managed block beside `eval_gemfile`

`rows.sh <cli> <repo> <work dir>` builds the state #2904's rule names
"a managed block an earlier run added" with real Bundler: a nested
project vendors `rack` while its `Gemfile` stands alone, then loads the
root `Gemfile` with `eval_gemfile` and keeps the block. It then runs
`vendor --check` plain, `--silent` and `--json`, `vendor --silent`, the
warning's remedy to its end, and the root project's undo.

12-27 15Z, `main` 585a105, Bundler 4.0.18, `rack` 3.2.9:

- `vendor --check --silent` prints the `Warning:` of
  `vendor_gem_loaded_project_owns_gem` on stderr (634 bytes, exit 0);
  `vendor --silent` prints nothing for the same gem. A comment on #3107.
- The remedy works: `rollback <purl>` takes the block out, the root
  project's vendored run adds its block and warns about the nested
  lock, `bundle install` in the nested project (plain, then frozen)
  loads `rack` from the root's vendored copy, and the nested
  `vendor --check` passes.
- The root project's `vendor --revert` warns that the nested lock
  still names the patch source; the nested frozen install then fails
  until `bundle install` runs there, as the warning says.

The script was assembled from the commands run that day and was not run
again as a whole.
