# A vendored project that lost a wired file, its ledger or one ledger entry

Scratch tests over the ten ecosystem fixtures
(`crates/socket-patch-cli/tests/vendor_ecosystem_fixtures`), run through
the built binary. Never commit them to `main`.

`fixtures.rs`: copy to `crates/socket-patch-cli/tests/zz_scratch_lockgone.rs`,
then `cargo test -p socket-patch-cli --test zz_scratch_lockgone <test> -- --nocapture`
(`ECO=<fixture>` runs one).

- `undo_after_a_wired_file_is_gone`: each file the ledger records, deleted
  one per row, then `vendor --revert` and `rollback`.
- `vendor_dir_deleted_then_each_command`: `.socket/vendor` deleted with the
  wiring left, then the check, each undo, and `vendor` followed by
  `vendor --revert`, with the tree compared to the pristine one.
- `one_ledger_entry_dropped`: `alpha`'s entry removed (a merge that kept one
  side of `state.json`, #991), then the check, `rollback` and
  `vendor --revert` with no manifest, and `vendor` with it.
- `maven_detail`, `maven_real_tool`, `maven_entry_dropped_steps`: the Maven
  fixture without its sixty filler dependencies, so real `mvn` resolves it.
  `M2PROBE=<dir>` is a Maven local repository that already holds the
  dependency plugin (`mvn -Dmaven.repo.local=<dir> dependency:list` once in
  any project). `VARIANT=dir|ledger|entry`, `UNDO="rollback --yes"`,
  `WET_ROLLBACK=1`, and `STEPS="cmd && cmd;M:cmd"` (`M:` keeps the offline
  manifest) pick the row.

`gradle.rs`: append to `tests/e2e_vendor_gradle_build.rs`; two vendored
dependencies on the real-Gradle suite's fake Central, one entry dropped.

12-21 01Z on 585a105:
- A wired file deleted: only Go (`go.mod`) and `requirements.txt` fail the
  undo (#3019 and its comment). The other eight finish with exit 0 and
  leave no file naming `.socket/vendor`.
- `.socket/vendor` deleted: nine fixtures refuse the check, the rollback
  and `vendor`. Maven's `vendor` adopts the wiring, and the undo after it
  leaves the repository block and `.mvn/maven.config` (#3021).
- One entry dropped: nine fixtures refuse (`vendor_ledger_missing`,
  `vendor_ledger_entry_missing`). Maven and Gradle pass it over: the check
  exits 0, `rollback` exits 0 and the build keeps the patched jar (#3021).
