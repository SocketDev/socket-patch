# Mutants of the crawlers, against their oracle tests

`mutants.diff` applies to 585a105 (`git apply`): a helper,
`socket_patch_core::spmut(<n>)`, and nine mutants behind it in the Composer,
Go, Cargo and NuGet crawlers, so one build serves them all. A mutant is on
while the file named by `SPMUT_FILE` at build time holds its number; with
the file absent the code is `main`'s. A file reaches the unit tests, the
integration tests and any CLI a suite starts.

    export SPMUT_FILE=<scratch>/spmut
    cargo test -p socket-patch-core --lib --test crawler_composer_e2e \
        --test crawler_nuget_e2e --test crawler_go_e2e --no-run
    echo 1 > $SPMUT_FILE; <test binary> crawlers::composer_crawler    (from crates/socket-patch-core)
    rm $SPMUT_FILE; git checkout -- crates

Set `NO_PROXY=127.0.0.1,localhost` for the whole lib suite: without it the
upstream client tests wait on the sandbox proxy.

| n | Mutant | On 585a105 |
|---|---|---|
| 1 | Composer: the batch of directory answers stops at the first hit | survives every test (#3032) |
| 2 | Composer: the last existing candidate wins | two integration tests; the oracle test passes |
| 3 | Go: `cache` skipped at any depth | the oracle test, one unit test |
| 4 | Cargo: hidden directories scanned | both oracle tests |
| 5 | NuGet: the normalized global folder not tried | one unit test |
| 6 | NuGet: no legacy folder matched by normalized version | one unit test |
| 7 | Go: the `go.sum`-scoped lookup skips `walk_reaches` | one unit test |
| 8 | NuGet: the as-written global folder not tried | the oracle test, other unit and two integration tests |
| 9 | Go: a partially extracted module is reported | the oracle test, two unit tests |

Entry 12-21 17:40Z. The run itself used a path written into the helper
where this diff reads `SPMUT_FILE`; the diff was applied and type-checked
(`cargo check -p socket-patch-core`), not rerun.
