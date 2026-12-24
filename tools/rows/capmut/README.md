# Mutants of the rollout cap (`scan --max-new-patches`)

`mutants.diff` applies to 585a105 (`git apply`): a helper,
`socket_patch_core::rollout::mutant(<n>)`, and 30 mutants behind it in core
`rollout.rs`, `rollout/stage.rs`, `hosted/memory/mod.rs` and the CLI's
`scan/mod.rs`, `scan/vendor_flow.rs` and `scan/hosted.rs`, so one build
serves them all. A mutant is on while the file named by `SPMUT_FILE` at
build time holds its number (read once per process); with the file absent
or `0` the code is `main`'s. A file reaches the unit tests, the integration
tests and the CLI a suite starts.

    export SPMUT_FILE=<scratch>/mutant
    cargo test --no-run -p socket-patch-core --lib
    cargo test --no-run -p socket-patch-cli --lib --test scan_rollout_e2e \
        --test hosted_memory_rollout --test hosted_memory_parity \
        --test e2e_socket_yml_policy --test scan_vendor_e2e \
        --test cli_parse_scan --test json_error_shape
    echo 20 > $SPMUT_FILE; <test binary> [filter]     (from the crate's directory)
    echo 0 > $SPMUT_FILE; git checkout -- crates

The core filter was `rollout memory max_new` (112 tests), the CLI unit
filter `rollout max_new deferred` (6). No other suite sets a cap, but two
hosted gem suites (`--json`) and the container-entrypoint suite (it refuses
the flag), and no mutant changes a run without one. Set
`NO_PROXY=127.0.0.1,localhost`.

| n | Mutant | On 585a105 |
|---|---|---|
| 1 | planner: an incomplete lookup still admits NEW rows | core, `scan_rollout_e2e`, `hosted_memory_rollout` |
| 2 | planner: a package an earlier directory admitted spends a slot | core, both suites, CLI unit |
| 3 | planner: the budget is the cap plus one | core, both suites, CLI unit |
| 4 | order: severity dropped | core, both suites |
| 5 | order: advisory count dropped | core, both suites |
| 6 | `resolve_max_new`: the variable over the flag | core only |
| 7 | `resolve_max_new`: the server ceiling ignored | core, `hosted_memory_rollout` |
| 8 | planner: an upgrade is not in `admitted` under a cap of 0 | core only (the CLI filters by the deferred rows; nothing reads `admitted`) |
| 9 | `lookup_incomplete`: a failed batch ignored | core only |
| 10 | `lookup_incomplete`: failed detail lookups ignored | core, `scan_rollout_e2e` |
| 11 | `mark_pinned` does nothing | core, `scan_rollout_e2e` |
| 12 | the plan does not write the carry | both suites, CLI unit |
| 13 | no `rollout_incomplete_lookup` warning | core, `scan_rollout_e2e` |
| 14 | lockless pins not counted as recorded | core only |
| 15 | `may_admit`, `may_admit_new` always true | core only |
| 16 | agent, `--json` arm: deferred rows stay selected | `scan_rollout_e2e` |
| 17 | `deferred_skips` empty | both suites, CLI unit |
| 18 | classify: an equal sibling replaces the recorded patch | core, `hosted_memory_rollout`, CLI unit |
| 19 | recorded view: no base-purl fallback | core only |
| 20 | agent, plain arm: deferred rows stay selected | **survives** (#3078) |
| 21 | vendored, `--json` arm: deferred rows stay selected | `scan_rollout_e2e` |
| 22 | vendored, plain arm: deferred rows stay selected | **survives** (#3078) |
| 23 | hosted: deferred rows stay candidates | both suites |
| 24 | planner: qualifier twins cost a slot each | core, `hosted_memory_rollout` |
| 25 | `records_package` always false | core, `scan_rollout_e2e` |
| 28 | hosted: a failed reference lookup is not incomplete | `scan_rollout_e2e` |
| 29 | scan: unanswered packages (the token-less path) are not incomplete | **survives** (#3078; no test built) |
| 31 | in memory: a root whose every lookup failed is not incomplete | **survives** (#3078) |
| 32 | in memory: `lookup_incomplete` ignored | **survives** (#3078) |
| 33 | in memory: a failed reference lookup is not incomplete | `hosted_memory_rollout` |

With the four tests of #3078 (the first commit of
`entries/refactor/20261224T133303Z.patch`): 20 and 22 fail
`the_cap_holds_in_every_output_form` (so do 16 and 21), 9 fails
`a_failed_batch_admits_nothing_new_under_a_cap`, 31 and 32 each fail one of
the two `memory_admits_nothing_new_*` tests. 29 still survives.

On the mutant binary with real npm (`../cap/`'s base project, cap 1): under
20 a plain agent scan patches and records all three packages and prints
"Rollout: 1 of 3 new patches applied"; under 22 a plain vendored scan
vendors all three; each `--json` run lands one.
