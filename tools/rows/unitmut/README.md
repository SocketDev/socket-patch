# Mutants of the rules behind six unit-test files nobody had mutated

`lastseen.py` listed `cargo_rewrite_order_tests.rs`,
`python_lock_union_tests.rs`, `purl_key_nuget_vendor_tests.rs`,
`pipenv_pylock_tests.rs` and `pypi_wheel_tests.rs` as never named, and
`platform_wheel_tests.rs` as read and not mutated (01-01 21Z).

`python3 mutate.py <repository>` puts a helper,
`socket_patch_core::spmut(<n>)`, and 21 mutants behind it into core, so one
build serves them all. A mutant is on while `SPMUT` holds its number (a
comma list turns several on; read once per process). Unset, the code is
`main`'s. Every replacement must match once or nothing is written.

    python3 mutate.py <repository>
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p socket-patch-core --lib --no-run   (3 min 11 s)
    ./run.sh <repository> <test binary> <out dir> <n> [filter...]    ("" for none; the whole suite: 100 s)
    git checkout -- crates

01-01 23Z, 585a105. The clean run: 9,698 passed, 1 ignored.

| n | Mutant | Fails |
|---|---|---|
| 1 | Cargo hosted lock: a repoint that only replaces `source` and `checksum` is not written into the model | four tests of `cargo_lock_equivalence_tests` and `cargo_rewrite_order_tests` |
| 2 | the same lock: a repoint that adds a line is treated as local (no second parse) | two of `cargo_lock_equivalence_tests` |
| 3 | the same lock: a package planned again is not parsed again | `a_package_planned_again_is_read_as_its_first_repoint_left_it` |
| 4 | the same lock: a splice that touches a pending one is not planned again | `a_rewrite_on_one_parse_matches_the_crate_by_crate_rewrite` |
| 5 | platform wheel refusal: a `?query` or `#fragment` after the wheel name is not cut off | `only_platform_or_abi_tagged_wheels_are_withheld` |
| 6 | wheel tags: the python tag is not looked at (`cp311-none-any` is portable) | nine of `platform_wheel_tests` |
| 7 | wheel tags: `py2` counts as a generic Python 3 tag | `only_platform_or_abi_tagged_wheels_are_withheld` |
| 20 | platform wheel refusal: warned and not withheld | ten of `platform_wheel_tests` |
| 21 | platform wheel refusal: one refused wheel withholds every pypi patch | `a_platform_wheel_withholds_only_its_own_patch` |
| 8 | Python lock inventory: a parsed `uv.lock` is not exclusive | `uv_lock_still_hides_requirements_pins` and one more |
| 9 | the same: a `uv.lock` is exclusive by its presence, parsed or not | `unparseable_uv_lock_falls_through_to_requirements` |
| 10 | the same: `poetry.lock` does not hide `requirements.txt` | `poetry_lock_unions_with_script_lock_and_hides_requirements` |
| 11 | the pure-wheel pick takes any wheel | eight of `lock_inventory` (`wheel_tests`, `recover_tests`, `tests`) |
| 12 | the same: `Pipfile.lock` hides `requirements.txt` | `pipfile_lock_inventory_reads_every_category_with_its_digest_set` |
| 13 | `pipenv_reads_pylock`: a governing uv, Poetry or PDM lock is not looked at | one hosted test, one of `vex::discover` |
| 14 | `pipenv_reads_pylock`: a `Pipfile.lock` is not looked at | one hosted, one vendored, one of `vex::discover` |
| 15 | the hosted lock pass does not ask it | `pylock_read_by_pipenv_is_refused_without_pipfile_lock` and one more |
| 16 | `vex` does not ask it | `pylock_read_by_pipenv_is_not_trusted` |
| 17 | the vendored router's own copy of the rule does not refuse | `pipenv_pylock_without_pipfile_lock_refuses` |
| 18 | the hosted requirements pass does not ask it (the pnpm pairing) | **nothing, in 9,698 tests** |
| 19 | `PurlKey`: no NuGet release identity | five of `utils::purl_key` |

Mutant 18 is a rule no test runs, not a rule that is right. The case it
guards is a pnpm 12 Python project with a `Pipfile` beside it, and `main`
rewrites `requirements.txt` there without its lock: #3164, rows in
`../pnpmpipfile/`. `zz_pnpm_pipfile_probe.rs` prints what the rewrite
returns for that project (put it in `patch/redirect/`, add
`#[cfg(test)] mod zz_pnpm_pipfile_probe;` to `mod.rs`, run it with
`--nocapture`, with and without `SPMUT=18`).

A survivor is a place to run, not a finding. Mutant 18 survives because
the check keeps two passes apart that should have stayed together.
