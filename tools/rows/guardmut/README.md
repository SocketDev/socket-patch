# Mutants of the parse memo's stores, the Python lookup and the crawlers' coordinate guards

`mutants.diff` applies to 585a105 (`git apply`): a helper,
`socket_patch_core::spmut(<n>)`, and 27 mutants behind it, so one build
serves them all. A mutant is on while the environment variable `SPMUT`
holds its number (read once per process); unset, the code is `main`'s. The
variable reaches the unit tests and a CLI started with it.

    cargo test -p socket-patch-core --lib --no-run
    SPMUT=<n> NO_PROXY=127.0.0.1,localhost <test binary> [filter]    (from crates/socket-patch-core)
    cargo build -p socket-patch-cli                                   (for ../hostile/hostilepurl.py)
    git checkout -- crates

| n | Mutant | On 585a105 (the core lib suite, 9,698 tests) |
|---|---|---|
| 1 | npm lock memo: the document from before the edit stored under the written bytes | 18 tests of `vendor::npm_lock` |
| 2 | pnpm lock memo: stored though a line holds a line break | survives (whether an edit can write such a line: not established) |
| 3 | Cargo lock memo: the document from before the edit stored | 17 tests of `vendor::cargo` |
| 4 | Composer lock memo: stored though the bytes are not the document's rendering | `memo_is_reseeded_only_with_the_docs_own_render` |
| 5 | Python: a copy that respells the release is not matched | three tests |
| 6 | Python: a respelled slot keeps a copy another slot spells as listed | `one_record_has_a_copy_that_several_spell` |
| 7 | Python: of several respelling PURLs the last has the copy | the same test |
| 8 | Python: a bare `.egg-info` file is not read (blocking twin) | two tests |
| 9 | Python: no directory-name fallback for `.egg-info` (blocking twin) | `egg_info_entries_are_listed` |
| 20, 21, 22, 25 | `find_by_purls` without its coordinate guard: Cargo, gem, NuGet; Maven's `is_path_safe` | each lookup's traversal test |
| 23, 24, 26, 27 | Composer's name gate, Go's coordinate gate, npm's component gate, the yarn modules-folder gate | one to three tests each (26: only the gate's own unit test) |
| 11 | Cargo `recorded_copy` without its guard | survives; `find_by_purls` behind it refuses |
| 12 | Cargo `locate_crates` (the lock-scoped crawl) without its guard | survives |
| 13, 28 | gem `platform_builds_among` without its two guards | survive |
| 14 | gem `find_builds` without the leaf guard | survives |
| 15 | gem `find_each_by_purl` without its guard | survives |
| 16 | NuGet's `project.assets.json` crawl without its guard | survives |
| 17 | Composer: an installer-name that is a path accepted | survives; `contain_in_project` behind it keeps the directory in the project |
| 18 | Composer: a configured `vendor-dir` that is not a safe path accepted | survives |
| 19 | JVM `locate_artifact` without the classifier and extension guards | survives |

The survivors were run over the unit tests only: not over the core
integration suites or any CLI suite. With the mutant CLI and
`../hostile/hostilepurl.py`: under 21, 22 and 25 a hostile record patches the
decoy; under 11 to 16, 19 and 28 every row is as on `main`; under 20 Cargo
still refuses (the decoy's `Cargo.toml` does not carry the hostile name).
